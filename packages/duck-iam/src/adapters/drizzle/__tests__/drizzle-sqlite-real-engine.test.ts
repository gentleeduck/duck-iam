// Runs the sqlite dialect on a real SQLite (`node:sqlite` via drizzle's `sqlite-proxy`), so refused SQL fails here.
// Pins sqlite's one atomic `ON CONFLICT` upsert against mysql's read-then-branch, which races.

// WARN: `node:sqlite` loads without a flag on Node 22.13+; a CI pin to 22.5-22.12 needs `--experimental-sqlite`.
import { DatabaseSync } from 'node:sqlite'
import { and, eq, gt, inArray, isNull, or } from 'drizzle-orm'
import { sqliteTable, text, withReplicas } from 'drizzle-orm/sqlite-core'
import { drizzle } from 'drizzle-orm/sqlite-proxy'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { IamEngine } from '../../../core/engine'
import { hasIamErrorCode, type IamError, metaOf } from '../../../core/errors'
import type { AccessControl } from '../../../core/types'
import { runAdapterCompliance } from '../../__compliance__/compliance'
import { OPTIONAL_SUPPORT } from '../../__compliance__/optional-support'
import type { IamDrizzle } from '../index'
import { IamDrizzleAdapter } from '../index'
import { iamAssignments, iamPolicies, iamRoles, iamSubjectAttrs } from '../sqlite'

/**
 * Mirrors the tables and unique indexes of `sqlite.schema.ts`. It leaves out the checks, the plain indexes and the
 * foreign key, which `DDL_WITH_ROLE_KEY` adds. Kept literal so a drift in either is visible here.
 */
const DDL = `
create table iam_policies (
  id text primary key not null, name text not null, description text, version integer not null default 1,
  algorithm text not null default 'deny-overrides', rules text not null, targets text,
  created_by text, updated_by text,
  created_at integer not null default (unixepoch()*1000), updated_at integer not null default (unixepoch()*1000)
);
create table iam_roles (
  id text primary key not null, name text not null, description text, permissions text not null,
  inherits text not null default '[]', scope text, metadata text, created_by text, updated_by text,
  created_at integer not null default (unixepoch()*1000), updated_at integer not null default (unixepoch()*1000)
);
create table iam_assignments (
  id text primary key not null, subject_id text not null, role_id text not null, scope text,
  starts_at integer, expires_at integer, attributes text, created_by text, updated_by text,
  created_at integer not null default (unixepoch()*1000), updated_at integer not null default (unixepoch()*1000)
);
create unique index uq_iam_assignments_subject_role_scope
  on iam_assignments (subject_id, role_id, scope) where scope is not null;
create unique index uq_iam_assignments_subject_role_global
  on iam_assignments (subject_id, role_id) where scope is null;
create table iam_subject_attrs (
  subject_id text primary key not null, data text not null, created_by text, updated_by text,
  created_at integer not null default (unixepoch()*1000), updated_at integer not null default (unixepoch()*1000)
);
`

interface IGates {
  /** Rows for a statement SQLite cannot run, such as one of MySQL's own, handed back without running it. */
  answer?: (sql: string, params: readonly unknown[]) => unknown[][] | undefined
  /** The statement SQLite runs in place of this one. */
  rewrite?: (sql: string) => string
  /** Awaited before the statement executes. */
  before?: (sql: string, params: readonly unknown[]) => Promise<void> | void
  /** Awaited after it executes, before its rows are handed back to drizzle. */
  after?: (sql: string, params: readonly unknown[]) => Promise<void> | void
}

/**
 * Real in-memory SQLite via drizzle's proxy driver. `log` records statements in order; the gates interleave writers.
 * NOTE: the mysql race sits between two statements, so `after` holds a writer once its read has answered "absent".
 */
function makeEngine(log: string[], gates?: IGates, { ddl = DDL, foreignKeys = true } = {}) {
  const raw = new DatabaseSync(':memory:', { enableForeignKeyConstraints: foreignKeys })
  raw.exec(ddl)
  const db = drizzle(async (sql, params, method) => {
    // The mysql dialect asks the connection's character sets once, which SQLite cannot answer. Left out of `log`, so
    // the statements counted are those of the call.
    if (sql.includes('@@character_set_client')) return { rows: [['utf8mb4', 'utf8mb4', 'utf8mb4']] }
    log.push(sql)
    const answered = gates?.answer?.(sql, params)
    if (answered !== undefined) return { rows: method === 'get' ? (answered[0] ?? []) : answered }
    await gates?.before?.(sql, params)
    const stmt = raw.prepare(gates?.rewrite?.(sql) ?? sql)
    if (method === 'run') {
      stmt.run(...(params as never[]))
      await gates?.after?.(sql, params)
      return { rows: [] }
    }
    const rows = stmt.all(...(params as never[])).map((r) => Object.values(r as object))
    await gates?.after?.(sql, params)
    return { rows: method === 'get' ? (rows[0] ?? []) : rows }
  })
  return { db, raw }
}

/** The DDL above with the foreign key the shipped schema puts on `role_id`. */
const DDL_WITH_ROLE_KEY = DDL.replace(
  'role_id text not null,',
  'role_id text not null references iam_roles (id) on delete cascade,',
)

const TABLES = { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles }
const OPS = { and, eq, gt, inArray, isNull, or }

/**
 * Both dialects share one SQLite: the mysql branch emits a plain `SELECT ... LIMIT 1` and `INSERT`, which SQLite runs,
 * so the control measures the real mysql chain.
 */
function adapterFor(
  dialect: 'sqlite' | 'mysql',
  db: unknown,
  onPolicyError?: (err: Error) => void,
  ops: Partial<typeof OPS> = OPS,
) {
  return new IamDrizzleAdapter<string, string, string, string, IamDrizzle.AnyDrizzleDb, typeof dialect>({
    ...(onPolicyError !== undefined && { onPolicyError }),
    db: db as IamDrizzle.AnyDrizzleDb,
    dialect,
    json: 'string',
    ops: ops as unknown as IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, typeof dialect>['ops'],
    tables: TABLES as unknown as IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, typeof dialect>['tables'],
  })
}

function role(id: string, name: string): AccessControl.IRole<string, string, string> {
  return { description: '', id, inherits: [], name, permissions: [{ action: 'read', resource: 'post' }] }
}

const isSelect = (sql: string) => /^\s*select/i.test(sql)

/** INFO: drizzle wraps driver errors as `Failed query: <sql>` with the engine's text on `cause`, so walk the chain. */
function classify(err: unknown): string {
  for (let e: unknown = err; e instanceof Error; e = e.cause) {
    if (/UNIQUE constraint failed/i.test(e.message)) return 'threw: duplicate key'
  }
  return `threw: ${(err as Error).message}`
}

describe('drizzle sqlite dialect, against a real SQLite engine', () => {
  it('saveRole issues one atomic upsert, with no read in front of it', async () => {
    const log: string[] = []
    const { db, raw } = makeEngine(log)
    await adapterFor('sqlite', db).saveRole(role('r1', 'Reader'))

    expect({
      reads: log.filter(isSelect).length,
      statements: log.length,
      storedName: raw.prepare('select name from iam_roles where id = ?').get('r1'),
      usesOnConflict: log.some((s) => /on conflict/i.test(s)),
    }).toEqual({ reads: 0, statements: 1, storedName: { name: 'Reader' }, usesOnConflict: true })
  })

  it('CONTROL: the same call on the mysql dialect reads first, then writes', async () => {
    const log: string[] = []
    const { db } = makeEngine(log)
    await adapterFor('mysql', db).saveRole(role('r1', 'Reader'))

    // Without this control, `statements: 1` above only proves something ran once.
    expect({ reads: log.filter(isSelect).length, statements: log.length }).toEqual({ reads: 1, statements: 2 })
  })

  it('two interleaved saveRole calls for one id both succeed and leave one row', async () => {
    const log: string[] = []
    let releaseFirst: (() => void) | undefined
    const firstHeld = new Promise<void>((resolve) => {
      releaseFirst = resolve
    })
    let held = false
    const { db, raw } = makeEngine(log, {
      after: async () => {
        // Hold the first writer after its first statement. On sqlite that is the whole write, so there is no stale
        // read to invalidate; forcing sqlite onto the mysql branch turns this red.
        if (!held) {
          held = true
          await firstHeld
        }
      },
    })
    const adapter = adapterFor('sqlite', db)
    const settle = (p: Promise<unknown>) =>
      p.then(
        () => 'ok' as const,
        (e: Error) => `threw: ${e.message}`,
      )

    const first = settle(adapter.saveRole(role('r1', 'First')))
    const second = settle(adapter.saveRole(role('r1', 'Second')))
    await second
    releaseFirst?.()

    expect({
      outcomes: await Promise.all([first, second]),
      rows: raw.prepare('select id from iam_roles').all(),
    }).toEqual({ outcomes: ['ok', 'ok'], rows: [{ id: 'r1' }] })
  })

  it('CONTROL: the same interleaving on the mysql dialect raises the driver duplicate-key error', async () => {
    const log: string[] = []
    let releaseFirst: (() => void) | undefined
    const firstHeld = new Promise<void>((resolve) => {
      releaseFirst = resolve
    })
    let held = false
    const { db, raw } = makeEngine(log, {
      after: async (sql) => {
        // Hold the first writer once its read has *executed* and answered "row
        // absent" - the stale observation the second writer then invalidates.
        if (!held && isSelect(sql)) {
          held = true
          await firstHeld
        }
      },
    })
    const adapter = adapterFor('mysql', db)
    const settle = (p: Promise<unknown>) => p.then(() => 'ok' as const, classify)

    const first = settle(adapter.saveRole(role('r1', 'First')))
    const second = settle(adapter.saveRole(role('r1', 'Second')))
    await second
    releaseFirst?.()

    // Both writers saw no row and took the insert branch; the held writer's insert hits the primary key and throws.
    // INFO: mysql-only, the cost of MySQL having no target-scoped `ON CONFLICT`.
    expect({
      outcomes: await Promise.all([first, second]),
      rows: raw.prepare('select id from iam_roles').all(),
    }).toEqual({ outcomes: ['threw: duplicate key', 'ok'], rows: [{ id: 'r1' }] })
  })
})

const HOUR = 60 * 60 * 1000

/**
 * Grants `roleId` to `subjectId` with no scope and an end one second ago, written while the clock read two seconds
 * earlier: a grant whose end has already passed is refused.
 */
async function assignEnded(
  adapter: {
    assignRole(subjectId: string, roleId: string, scope?: string, opts?: { expiresAt?: Date }): Promise<void>
  },
  subjectId: string,
  roleId: string,
): Promise<void> {
  const expiresAt = new Date(Date.now() - 1000)
  vi.useFakeTimers({ toFake: ['Date'] })
  try {
    vi.setSystemTime(expiresAt.getTime() - 1000)
    await adapter.assignRole(subjectId, roleId, undefined, { expiresAt })
  } finally {
    vi.useRealTimers()
  }
}

describe('drizzle sqlite dialect: an elapsed assignment does not block its own re-grant', () => {
  it('assignRole revives an elapsed unscoped assignment instead of leaving it blocked forever', async () => {
    const { db } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    await assignEnded(adapter, 'sub-1', 'editor')

    await adapter.assignRole('sub-1', 'editor')

    expect(await adapter.getSubjectRoles('sub-1')).toEqual(['editor'])
  })

  it('CONTROL: assignRole is still a no-op for an exact repeat of an active grant', async () => {
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    const expiresAt = new Date(Date.now() + HOUR)
    await adapter.assignRole('sub-1', 'editor', 'org-1', { attributes: { tier: 'gold' }, expiresAt })

    await adapter.assignRole('sub-1', 'editor', 'org-1', {
      // A start already past, the same end and the same bag in another key order: the grant it asks for is held.
      attributes: { tier: 'gold' },
      expiresAt: new Date(expiresAt.getTime()),
      startsAt: new Date(Date.now() - HOUR),
    })

    expect(raw.prepare('select starts_at, expires_at, attributes from iam_assignments').all()).toEqual([
      { attributes: '{"tier":"gold"}', expires_at: expiresAt.getTime(), starts_at: null },
    ])
  })

  it('assignRoleMany revives an elapsed assignment for one row without disturbing an active sibling', async () => {
    const { db } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    await adapter.saveRole(role('viewer', 'Viewer'))
    await assignEnded(adapter, 'sub-1', 'editor')
    const viewerEnds = new Date(Date.now() + HOUR)
    await adapter.assignRole('sub-1', 'viewer', undefined, { expiresAt: viewerEnds })

    await adapter.assignRoleMany([
      { roleId: 'editor', subjectId: 'sub-1' },
      { opts: { expiresAt: viewerEnds }, roleId: 'viewer', subjectId: 'sub-1' },
    ])

    const rolesAfter = await adapter.getSubjectRoles('sub-1')
    expect(rolesAfter).toContain('editor')
    expect(rolesAfter).toContain('viewer')
    expect(rolesAfter).toHaveLength(2)
  })

  it('CONTROL: assignRoleMany is still a no-op for an exact repeat of an active grant', async () => {
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    const expiresAt = new Date(Date.now() + HOUR)
    await adapter.assignRole('sub-1', 'editor', undefined, { expiresAt })

    const changed = await adapter.assignRoleMany([{ opts: { expiresAt }, roleId: 'editor', subjectId: 'sub-1' }])

    expect(changed).toEqual([])
    const row = raw
      .prepare('select expires_at from iam_assignments where subject_id = ? and role_id = ?')
      .get('sub-1', 'editor')
    expect(row).not.toEqual({ expires_at: null })
  })
})

describe('drizzle grants and revokes, against a real SQLite engine', () => {
  it('assignRoleMany stores the attributes of each row', async () => {
    const { db } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))

    await adapter.assignRoleMany([
      { opts: { attributes: { reason: 'cover' } }, roleId: 'editor', scope: 'org-1', subjectId: 'sub-1' },
      { roleId: 'editor', scope: 'org-2', subjectId: 'sub-1' },
    ])

    expect(await adapter.getSubjectScopedRoles('sub-1')).toEqual([
      { attributes: { reason: 'cover' }, role: 'editor', scope: 'org-1' },
      { role: 'editor', scope: 'org-2' },
    ])
  })

  // SECURITY: `or()` of nothing is no condition, and a `DELETE` without a condition empties the table.
  it.each(['sqlite', 'mysql'] as const)('an empty batch changes nothing, on %s', async (dialect) => {
    const log: string[] = []
    const { db, raw } = makeEngine(log)
    raw.exec("insert into iam_assignments (id, subject_id, role_id) values ('a1', 'sub-1', 'editor')")
    const adapter = adapterFor(dialect, db)

    expect(await adapter.revokeRoleMany([])).toEqual([])
    expect(await adapter.assignRoleMany([])).toEqual([])

    expect(log).toEqual([])
    expect(await adapter.getSubjectRoles('sub-1')).toEqual(['editor'])
  })

  // The drivers refuse an async transaction callback, so the batch opens none here, and takes no lock on a role.
  it('assignRoleMany opens no transaction and locks no role on SQLite', async () => {
    const log: string[] = []
    const { db } = makeEngine(log)
    const adapter = adapterFor('sqlite', db)
    for (const id of ['admin', 'viewer']) await adapter.saveRole(role(id, id))
    log.length = 0
    await adapter.assignRoleMany([
      { roleId: 'admin', subjectId: 'sub-1' },
      { roleId: 'viewer', subjectId: 'sub-2' },
    ])
    expect(log.filter((sql) => /\bfor (share|update)\b|\bbegin\b|\bsavepoint\b/i.test(sql))).toEqual([])
    expect(log.some((sql) => /^\s*insert/i.test(sql))).toBe(true)
  })

  // SQLite opens no transaction for the adapter, so a revoke in one statement for each row that takes more than one role
  // of a subject is refused before any delete: a check between two deletes could see a grant without the ban beside it.
  it('revokeRoleMany removes the same rows without `ops.or`, one statement for each', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    const { or: _or, ...withoutOr } = OPS
    const outcome = async (ops: Partial<typeof OPS>, rows: readonly { roleId: string; subjectId: string }[]) => {
      const log: string[] = []
      const { db } = makeEngine(log)
      const adapter = adapterFor('sqlite', db, undefined, ops)
      for (const id of ['admin', 'editor', 'viewer']) await adapter.saveRole(role(id, id))
      await adapter.assignRole('sub-1', 'admin')
      await adapter.assignRole('sub-1', 'editor')
      await adapter.assignRole('sub-3', 'viewer')
      const changed = await adapter.revokeRoleMany(rows).catch((err: unknown) => (err as { code?: string }).code)
      const deletes = log.filter((sql) => /^\s*delete/i.test(sql)).length
      const left = [...(await adapter.getSubjectRoles('sub-1')), ...(await adapter.getSubjectRoles('sub-3'))]
      return { changed, deletes, left }
    }
    const rows = [
      { roleId: 'admin', subjectId: 'sub-1' },
      { roleId: 'never-given', subjectId: 'sub-2' },
      { roleId: 'viewer', subjectId: 'sub-3' },
    ]
    const twoOfOne = [
      { roleId: 'admin', subjectId: 'sub-1' },
      { roleId: 'editor', subjectId: 'sub-1' },
    ]

    expect(await outcome(OPS, rows)).toEqual({ changed: [0, 2], deletes: 1, left: ['editor'] })
    expect(await outcome(withoutOr, rows)).toEqual({ changed: [0, 2], deletes: 3, left: ['editor'] })
    expect(await outcome(OPS, twoOfOne)).toEqual({ changed: [0, 1], deletes: 1, left: ['viewer'] })
    expect(await outcome(withoutOr, twoOfOne)).toEqual({
      changed: 'IAM_ENGINE_BATCH_NOT_ATOMIC',
      deletes: 0,
      left: ['admin', 'editor', 'viewer'],
    })
    warn.mockRestore()
  })

  it('assignRole reports a database failure as it is, not as an unknown role', async () => {
    const { db, raw } = makeEngine([], {
      before: (sql) => {
        if (/^\s*insert/i.test(sql)) throw new Error('SQLITE_BUSY: database is locked')
      },
    })
    raw.exec("insert into iam_roles (id, name, permissions) values ('editor', 'Editor', '[]')")
    const err = await adapterFor('sqlite', db)
      .assignRole('sub-1', 'editor')
      .catch((e: unknown) => e)
    expect(hasIamErrorCode(err, 'IAM_ROLE_NOT_FOUND')).toBe(false)
    expect((err as Error).cause).toMatchObject({ message: 'SQLITE_BUSY: database is locked' })
  })
})

describe('drizzle setSubjectAttributes when the read fails, against a real SQLite engine', () => {
  const isAttrRead = (sql: string) => isSelect(sql) && /iam_subject_attrs/i.test(sql)
  const storedData = (raw: DatabaseSync) =>
    raw.prepare('select data from iam_subject_attrs where subject_id = ?').get('u1')
  const messages = (err: unknown): string => {
    const out: string[] = []
    for (let e: unknown = err; e instanceof Error; e = e.cause) out.push(e.message)
    return out.join(' <- ')
  }

  function seeded() {
    const log: string[] = []
    const failing = { read: false }
    const { db, raw } = makeEngine(log, {
      before: (sql) => {
        if (failing.read && isAttrRead(sql)) throw new Error('SQLITE_BUSY: database is locked')
      },
    })
    const errors: Error[] = []
    const adapter = adapterFor('sqlite', db, (err) => errors.push(err))
    return { adapter, errors, failing, log, raw }
  }

  it('CONTROL: a healthy merge keeps the attribute the call did not name', async () => {
    const { adapter, raw } = seeded()
    await adapter.setSubjectAttributes('u1', { suspended: true, tier: 'gold' })
    await adapter.setSubjectAttributes('u1', { tier: 'silver' })
    expect(JSON.parse(String(storedData(raw)?.data))).toEqual({ suspended: true, tier: 'silver' })
  })

  it('a failed read refuses the write and lands nothing', async () => {
    const { adapter, failing, log, raw } = seeded()
    await adapter.setSubjectAttributes('u1', { suspended: true, tier: 'gold' })
    const before = storedData(raw)
    failing.read = true
    const writesBefore = log.filter((sql) => !isSelect(sql)).length

    const outcome = await adapter.setSubjectAttributes('u1', { tier: 'silver' }).then(
      () => 'resolved',
      (err: unknown) => messages(err),
    )

    expect(outcome).toContain('SQLITE_BUSY')
    expect(storedData(raw)).toEqual(before)
    expect(log.filter((sql) => !isSelect(sql)).length).toBe(writesBefore)
  })

  it('a failed read is not reported as a policy error', async () => {
    const { adapter, errors, failing } = seeded()
    failing.read = true
    await adapter.setSubjectAttributes('u1', { tier: 'silver' }).catch(() => undefined)
    expect(errors).toEqual([])
  })

  // SECURITY: merged onto `{}`, a write of any key dropped what the corrupt bag held, a hand-edited `suspended` among
  // it, and the deny on it lapsed. The row is repaired by SQL, or by a write that names every key the read refuses.
  it.each([
    ['text that does not parse', '{"suspended": true,'],
    ['an array', '["not","a","bag"]'],
  ])('refuses a write onto a bag holding %s, keeps the row, and reports it', async (_label, data) => {
    const { adapter, errors, raw } = seeded()
    raw.prepare('insert into iam_subject_attrs (subject_id, data) values (?, ?)').run('u1', data)

    await expect(adapter.setSubjectAttributes('u1', { tier: 'silver' })).rejects.toMatchObject({
      code: 'IAM_ATTRIBUTES_CORRUPT',
    })
    expect({ errors: errors.length > 0, stored: storedData(raw)?.data }).toEqual({ errors: true, stored: data })
  })

  // A nested value 6.0.0 stored makes the read refuse the whole bag, though its other keys read as they are.
  it('keeps the readable keys of a bag the read refuses, once the write names every key it refuses', async () => {
    const { adapter, raw } = seeded()
    const nested = JSON.stringify({ prefs: { theme: { dark: true } }, suspended: true })
    raw.prepare('insert into iam_subject_attrs (subject_id, data) values (?, ?)').run('u1', nested)

    await expect(adapter.setSubjectAttributes('u1', { tier: 'silver' })).rejects.toMatchObject({
      code: 'IAM_ATTRIBUTES_CORRUPT',
    })
    expect(storedData(raw)?.data).toBe(nested)
    await adapter.setSubjectAttributes('u1', { prefs: null, tier: 'silver' })
    expect(await adapter.getSubjectAttributes('u1')).toEqual({ prefs: null, suspended: true, tier: 'silver' })
  })
})

describe('attribute bags SQLite holds as a BLOB, against a real SQLite engine', () => {
  // SECURITY: node:sqlite hands a BLOB over as a Uint8Array, which was read as a bag of byte indices: the suspension and
  // the per-grant deny missed with no report, and the next write saved those indices over the bag.
  it('refuses a BLOB bag on read and on write, and keeps it', async () => {
    const errors: Error[] = []
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db, (err) => errors.push(err))
    const blob = new TextEncoder().encode('{"suspended":true}')
    raw.prepare('insert into iam_subject_attrs (subject_id, data) values (?, ?)').run('u1', blob)

    await expect(adapter.getSubjectAttributes('u1')).rejects.toMatchObject({ code: 'IAM_ATTRIBUTES_CORRUPT' })
    await expect(adapter.setSubjectAttributes('u1', { plan: 'pro' })).rejects.toMatchObject({
      code: 'IAM_ATTRIBUTES_CORRUPT',
    })
    expect(raw.prepare('select typeof(data) as t from iam_subject_attrs').get()).toEqual({ t: 'blob' })
  })

  it('refuses the read of a grant whose bag is a BLOB, and reports it', async () => {
    const errors: Error[] = []
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db, (err) => errors.push(err))
    await adapter.saveRole(role('editor', 'Editor'))
    raw
      .prepare(
        `insert into iam_assignments (id, subject_id, role_id, scope, attributes) values ('a1', 'u1', 'editor', 'org-1', ?)`,
      )
      .run(new TextEncoder().encode('{"risk":90}'))

    await expect(adapter.getSubjectScopedRoles('u1')).rejects.toMatchObject({
      code: 'IAM_ATTRIBUTES_CORRUPT',
      meta: { adapter: 'drizzle', reason: 'not-object', subjectId: 'u1' },
    })
    expect(errors.length).toBe(1)
  })
})

// SECURITY: JSON.parse keeps the later of two equal keys with no word, while SQLite's json_extract and json_set act on
// the first. A hand edit, a text append or a json_object with a key given twice made the adapter read a deny's effect,
// a suspension or a role's permissions otherwise than the store and its own SQL, and the next write erased the other.
describe('stored JSON text that gives a key twice, against a real SQLite engine', () => {
  it('refuses a bag that gives a key twice on read and on write, names the key, and keeps the row', async () => {
    const errors: Error[] = []
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db, (err) => errors.push(err))
    const data = '{"suspended":true,"plan":"free","suspended":false}'
    raw.prepare('insert into iam_subject_attrs (subject_id, data) values (?, ?)').run('u1', data)

    await expect(adapter.getSubjectAttributes('u1')).rejects.toMatchObject({
      code: 'IAM_ATTRIBUTES_CORRUPT',
      meta: { adapter: 'drizzle', reason: 'parse-failed', subjectId: 'u1' },
    })
    await expect(adapter.setSubjectAttributes('u1', { plan: 'pro' })).rejects.toMatchObject({
      code: 'IAM_ATTRIBUTES_CORRUPT',
    })
    expect(raw.prepare('select data from iam_subject_attrs').get()).toEqual({ data })
    expect(errors.map((e) => e.message)).toContain('Attributes for "u1" have a duplicate key "suspended"')
  })

  it('refuses a policy whose rules give a key twice, as an unreadable policy', async () => {
    const errors: Error[] = []
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db, (err) => errors.push(err))
    const rules =
      '[{"id":"d","effect":"deny","priority":1,"actions":["read"],"resources":["post"],"conditions":{"all":[]},' +
      '"effect":"allow"}]'
    raw
      .prepare('insert into iam_policies (id, name, algorithm, rules) values (?, ?, ?, ?)')
      .run('p1', 'P', 'deny-overrides', rules)

    await expect(adapter.listPolicies()).rejects.toMatchObject({
      code: 'IAM_UNREADABLE_POLICY',
      meta: { adapter: 'drizzle', detail: 'duplicate key "effect"', policyId: 'p1' },
    })
    expect(errors.map((e) => e.message)).toEqual(['duplicate key "effect"'])
  })

  it('refuses a role whose permissions give a key twice, as an unreadable role', async () => {
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db, () => {})
    const permissions = '[{"action":"read","resource":"post","resource":"comment"}]'
    raw.prepare('insert into iam_roles (id, name, permissions) values (?, ?, ?)').run('editor', 'E', permissions)

    await expect(adapter.getRole('editor')).rejects.toMatchObject({
      code: 'IAM_UNREADABLE_ROLE',
      meta: { adapter: 'drizzle', detail: 'duplicate key "resource"', roleId: 'editor' },
    })
  })

  // SECURITY: kept without its bag, the grant still granted the role while a deny reading `risk` from it missed.
  it("refuses a subject whose grant's bag gives a key twice, and the engine denies them", async () => {
    const errors: Error[] = []
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db, (err) => errors.push(err))
    await adapter.saveRole(role('editor', 'Editor'))
    raw
      .prepare(
        `insert into iam_assignments (id, subject_id, role_id, scope, attributes) values ('a1', 'u1', 'editor', 'org-1', ?)`,
      )
      .run('{"risk":90,"risk":10}')

    await expect(adapter.getSubjectScopedRoles('u1')).rejects.toMatchObject({
      code: 'IAM_ATTRIBUTES_CORRUPT',
      meta: { adapter: 'drizzle', reason: 'parse-failed', subjectId: 'u1' },
    })
    expect(errors.map((e) => e.message)).toEqual(['duplicate key "risk"'])
    const engine = new IamEngine({ adapter, cacheTTL: 0, hooks: { onError: () => undefined } })
    const post = { attributes: {}, type: 'post' }
    expect(await engine.can('u1', 'read', post, undefined, 'org-1')).toBe(false)
    raw.prepare(`update iam_assignments set attributes = '{"risk":10}'`).run()
    expect(await engine.can('u1', 'read', post, undefined, 'org-1')).toBe(true)
  })

  it('CONTROL: reads a key that appears in two objects, and a value that holds the text of a key', async () => {
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    raw
      .prepare('insert into iam_subject_attrs (subject_id, data) values (?, ?)')
      .run('u1', '{"plan":"plan","note":"\\"plan\\":1"}')
    expect(await adapter.getSubjectAttributes('u1')).toEqual({ note: '"plan":1', plan: 'plan' })
  })
})

describe('attribute writes the store cannot keep as given, against a real SQLite engine', () => {
  // node:sqlite reads `a\u0000b` back as `a`, so the bag of another subject was read and written.
  it('refuses a subject id a SQLite driver hands back as another', async () => {
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    await expect(adapter.setSubjectAttributes('u1\u0000x', { plan: 'pro' })).rejects.toMatchObject({
      code: 'IAM_VALIDATION_FAILED',
    })
    expect(raw.prepare('select count(*) as n from iam_subject_attrs').get()).toEqual({ n: 0 })
  })
})

describe('drizzle on withReplicas, against two real SQLite engines', () => {
  // The replica never catches up here, as one behind by any lag.
  const replicated = () => {
    const primary = makeEngine([])
    const replica = makeEngine([])
    const db = withReplicas(primary.db as never, [replica.db as never])
    return { adapter: adapterFor('sqlite', db), primary }
  }

  // SECURITY: the write merged onto the replica's bag, which lacked the suspension the call before had written.
  it('merges an attribute write onto the bag the primary holds', async () => {
    const { adapter, primary } = replicated()
    await adapter.setSubjectAttributes('u1', { suspended: true })
    await adapter.setSubjectAttributes('u1', { plan: 'pro' })

    const row = primary.raw.prepare('select data from iam_subject_attrs').get()
    expect(JSON.parse(String(row?.data))).toEqual({ plan: 'pro', suspended: true })
  })

  // SECURITY: a grant cut short during the lag read the replica's "no grant", the insert skipped the one the primary
  // held, and the grant stayed permanent with no error.
  it('reads the held grant on the primary, so a grant cut short is refused', async () => {
    const { adapter, primary } = replicated()
    await adapter.saveRole(role('editor', 'Editor'))
    await adapter.assignRole('u1', 'editor')

    await expect(
      adapter.assignRole('u1', 'editor', undefined, { expiresAt: new Date(Date.now() + HOUR) }),
    ).rejects.toMatchObject({ code: 'IAM_ASSIGN_GRANT_HELD' })
    expect(primary.raw.prepare('select expires_at from iam_assignments').all()).toEqual([{ expires_at: null }])
  })
})

// SECURITY: a row the adapter cannot read denies every check until it is fixed, and an admin write is how it is fixed.
// The writes count the table they would make from the stored rows, so a read that throws must not stop them.
describe('an admin write repairs a row the adapter cannot read, against a real SQLite engine', () => {
  const post = { attributes: {}, type: 'post' }
  const editor: AccessControl.IRole<string, string, string> = {
    id: 'editor',
    name: 'Editor',
    permissions: [{ action: 'read', resource: 'post' }],
  }

  function broken() {
    const { db, raw } = makeEngine([])
    const engine = new IamEngine({ adapter: adapterFor('sqlite', db, () => undefined), cacheTTL: 0 })
    raw.prepare('insert into iam_assignments (id, subject_id, role_id) values (?, ?, ?)').run('a1', 'u1', 'editor')
    // A half-written row, and a policy under the id that 6.0.0 keeps for the one built from the roles.
    raw.prepare('insert into iam_roles (id, name, permissions) values (?, ?, ?)').run('editor', 'Editor', '[{"action":')
    raw
      .prepare('insert into iam_policies (id, name, algorithm, rules) values (?, ?, ?, ?)')
      .run('__rbac__', 'old', 'deny-overrides', '[]')
    return { engine, raw }
  }

  it('saves over one broken row while another is still broken, and checks work once both are gone', async () => {
    const { engine } = broken()
    expect(await engine.can('u1', 'read', post)).toBe(false)

    await engine.admin.saveRole(editor)
    expect(await engine.can('u1', 'read', post)).toBe(false)
    await engine.admin.deletePolicy('__rbac__')
    expect(await engine.can('u1', 'read', post)).toBe(true)
  })

  // An import plans its policy writes from the stored policies, so one it cannot read stops it in merge mode too. A
  // broken role does not: every role save is planned as one that can grant and take away, whatever was stored.
  it('saves a policy while a row is broken, and imports in merge mode once no policy is', async () => {
    const { engine, raw } = broken()
    await engine.admin.savePolicy({ algorithm: 'deny-overrides', id: 'p1', name: 'P1', rules: [] })
    const snapshot = { exportedAt: new Date(0).toISOString(), policies: [], roles: [editor], schemaVersion: 1 as const }
    await expect(engine.admin.import(snapshot, { mode: 'merge' })).rejects.toSatisfy(
      (err: unknown) => hasIamErrorCode(err, 'IAM_UNREADABLE_POLICY') && err.meta.policyId === '__rbac__',
    )
    expect(raw.prepare("select permissions from iam_roles where id = 'editor'").get()?.permissions).toBe('[{"action":')

    await engine.admin.deletePolicy('__rbac__')
    await engine.admin.import(snapshot, { mode: 'merge' })
    expect(raw.prepare("select permissions from iam_roles where id = 'editor'").get()?.permissions).toBe(
      JSON.stringify(editor.permissions),
    )
  })

  it('still refuses a write that alone would make the table too large', async () => {
    const { engine, raw } = broken()
    // 1,001 actions and 1,000 resources: one cell too many for the table, and nothing else in it to count.
    const permissions = [
      ...Array.from({ length: 1001 }, (_, i) => ({ action: `a${i}`, resource: 'r0' })),
      ...Array.from({ length: 999 }, (_, i) => ({ action: 'a0', resource: `r${i + 1}` })),
    ]
    const refused = await engine.admin.saveRole({ id: 'huge', name: 'Huge', permissions }).then(
      () => [],
      (err: unknown) => (hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') ? err.meta.issues : [err]),
    )
    expect(refused).toEqual([
      'LIMIT_EXCEEDED: The table would hold 1001 actions x 1000 resources = 1001000 pairs; the limit is 1000000',
    ])
    expect(raw.prepare("select id from iam_roles where id = 'huge'").get()).toBeUndefined()
  })

  it('CONTROL: an import in replace mode stops, since it must list the rows it deletes', async () => {
    const { engine, raw } = broken()
    await expect(
      engine.admin.import(
        { exportedAt: new Date(0).toISOString(), policies: [], roles: [editor], schemaVersion: 1 as const },
        { mode: 'replace' },
      ),
    ).rejects.toSatisfy(
      (err: unknown) => hasIamErrorCode(err, 'IAM_UNREADABLE_POLICY') || hasIamErrorCode(err, 'IAM_UNREADABLE_ROLE'),
    )
    expect(raw.prepare("select permissions from iam_roles where id = 'editor'").get()?.permissions).toBe('[{"action":')
  })
})

// SECURITY: under first-applicable the first policy that applies decides. An upsert keeps a stored row's place, so a
// replace import into a store that wrote the same ids in another order left it deciding by the old order.
describe('a replace import under first-applicable, against a real SQLite engine', () => {
  const rule = (effect: 'allow' | 'deny', resource: string) => ({
    actions: ['*'],
    conditions: { all: [] },
    effect,
    id: `${effect}-${resource}`,
    priority: 1,
    resources: [resource],
  })
  const staff: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'staff',
    name: 'Staff',
    rules: [rule('allow', '*')],
  }
  const denyDrafts: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'deny-drafts',
    name: 'Deny drafts',
    rules: [rule('deny', 'draft')],
  }
  const member: AccessControl.IRole = { id: 'member', name: 'Member', permissions: [] }

  it('leaves the policies in the snapshot order, so a draft is denied as staging denies it', async () => {
    const { db } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    for (const p of [staff, denyDrafts]) await adapter.savePolicy(p)
    await adapter.saveRole(member)
    await adapter.assignRole('bob', 'member')
    const engine = new IamEngine({ adapter, cacheTTL: 0, mode: 'development', policyCombine: 'first-applicable' })
    const draft = { attributes: {}, type: 'draft' }
    expect(await engine.can('bob', 'read', draft)).toBe(true)

    const snapshot = { exportedAt: '', policies: [denyDrafts, staff], roles: [member], schemaVersion: 1 as const }
    // Outside a transaction the move is refused, since `staff` would be missing between its delete and its save.
    await expect(engine.admin.import(snapshot, { mode: 'replace' })).rejects.toSatisfy((err: unknown) =>
      hasIamErrorCode(err, 'IAM_ENGINE_IMPORT_ORDER_NEEDS_TRANSACTION'),
    )
    await db.transaction(async (tx) => {
      const bound = engine.withTransaction(tx)
      await bound.admin.import(snapshot, { mode: 'replace' })
    })
    expect([(await adapter.listPolicies()).map((p) => p.id), await engine.can('bob', 'read', draft)]).toEqual([
      ['deny-drafts', 'staff'],
      false,
    ])
  })

  it('rolls a failed move back, so the stored order and its deny stay', async () => {
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    for (const p of [denyDrafts, staff]) await adapter.savePolicy(p)
    await adapter.saveRole(member)
    await adapter.assignRole('bob', 'member')
    const engine = new IamEngine({ adapter, cacheTTL: 0, mode: 'development', policyCombine: 'first-applicable' })
    const snapshot = { exportedAt: '', policies: [staff, denyDrafts], roles: [member], schemaVersion: 1 as const }
    // The save after `deny-drafts` is deleted to move it fails, as a lost connection would.
    raw.exec(
      "create trigger fail_save before insert on iam_policies when new.id = 'deny-drafts' begin select raise(abort, 'connection lost'); end",
    )
    const err = await db
      .transaction(async (tx) => {
        await engine.withTransaction(tx).admin.import(snapshot, { mode: 'replace' })
      })
      .then(
        () => undefined,
        (e: unknown) => e,
      )
    const lost = (e: unknown): boolean => e instanceof Error && (e.message.includes('connection lost') || lost(e.cause))
    expect([lost(err), (await adapter.listPolicies()).map((p) => p.id)]).toEqual([true, ['deny-drafts', 'staff']])
    expect(await engine.can('bob', 'read', { attributes: {}, type: 'draft' })).toBe(false)
  })
})

// SECURITY: where the database checks no foreign key, the adapter alone keeps a grant from outliving its role, also when
// the grant and the delete of the role run at once. Otherwise a role created later under that id goes to its holder
// again. With the key, `ON DELETE CASCADE` covers it, which the control pins.
describe.each([
  ['without a foreign key', DDL, false],
  ['CONTROL: with the foreign key', DDL_WITH_ROLE_KEY, true],
] as const)('a grant made while its role is deleted does not outlive it, on SQLite %s', (_label, ddl, foreignKeys) => {
  type Adapter = ReturnType<typeof adapterFor>

  /** An adapter whose next statement that `match`es is held, once, until `release` is called. */
  function race() {
    let armed: { match: (sql: string) => boolean; reached: () => void; held: Promise<void> } | undefined
    const after = async (sql: string) => {
      const gate = armed
      if (gate === undefined || !gate.match(sql)) return
      armed = undefined
      gate.reached()
      await gate.held
    }
    const { db, raw } = makeEngine([], { after }, { ddl, foreignKeys })
    const pauseAfter = (match: (sql: string) => boolean) => {
      let reached!: () => void
      let release!: () => void
      const atGate = new Promise<void>((resolve) => {
        reached = resolve
      })
      armed = { held: new Promise<void>((resolve) => (release = resolve)), match, reached }
      return { atGate, release: () => release() }
    }
    const grantsOf = (roleId: string) =>
      raw.prepare('select subject_id from iam_assignments where role_id = ?').all(roleId)
    return { adapter: adapterFor('sqlite', db), grantsOf, pauseAfter }
  }

  const roleRead = (sql: string) => isSelect(sql) && /from "iam_roles"/i.test(sql)
  const grantSweep = (sql: string) => /^\s*delete from "iam_assignments"/i.test(sql)
  const outcome = (call: Promise<unknown>) =>
    call.then(
      () => 'granted',
      (err: unknown) => (hasIamErrorCode(err, 'IAM_ROLE_NOT_FOUND') ? 'refused' : err),
    )
  const grants: [string, (adapter: Adapter) => Promise<unknown>][] = [
    ['assignRole', (adapter) => adapter.assignRole('mallory', 'temp')],
    ['assignRoleMany', (adapter) => adapter.assignRoleMany([{ roleId: 'temp', subjectId: 'mallory' }])],
  ]

  it.each(grants)('%s that read the role before the delete is refused, and leaves no grant', async (_name, grant) => {
    const { adapter, grantsOf, pauseAfter } = race()
    await adapter.saveRole(role('temp', 'Temp'))
    const { atGate, release } = pauseAfter(roleRead)
    const granting = outcome(grant(adapter))
    await atGate
    await adapter.deleteRole('temp')
    release()

    expect(await granting).toBe('refused')
    expect(grantsOf('temp')).toEqual([])
    await adapter.saveRole(role('temp', 'Temp again'))
    expect(await adapter.getSubjectRoles('mallory')).toEqual([])
  })

  it.each(grants)('%s made while the delete runs leaves no grant once the role is gone', async (_name, grant) => {
    const { adapter, grantsOf, pauseAfter } = race()
    await adapter.saveRole(role('temp', 'Temp'))
    const { atGate, release } = pauseAfter(grantSweep)
    const deleting = adapter.deleteRole('temp')
    await atGate
    await outcome(grant(adapter))
    release()
    await deleting

    expect(grantsOf('temp')).toEqual([])
    await adapter.saveRole(role('temp', 'Temp again'))
    expect(await adapter.getSubjectRoles('mallory')).toEqual([])
  })
})

// SECURITY: SQLite keeps a text column as UTF-8, where half of a surrogate pair becomes U+FFFD, and keeps a JSON column
// as text, with the `\u` escape `JSON.stringify` writes. So in 6.0.0 `x\uD800` read the grants and attributes of
// `x\uFFFD`, a deny on a role saved as `r\uD800` reached none of its holders, and a policy saved as `p\uDBFF` replaced
// the deny kept as `p\uFFFD`.
describe('text that is not well-formed, against a real SQLite engine', () => {
  const post = { attributes: {}, type: 'post' }
  const admin = { id: 'admin', name: 'Admin', permissions: [{ action: 'delete', resource: 'post' }] }
  const member = { id: 'member', name: 'Member', permissions: [{ action: 'read', resource: 'post' }] }
  const read = (effect: 'allow' | 'deny', resource: string) => ({
    actions: ['read'],
    conditions: { all: [] },
    effect,
    id: `${effect}-${resource}`,
    priority: 1,
    resources: [resource],
  })
  const policy = (id: string, rules: AccessControl.IRule[], targets?: AccessControl.IPolicy['targets']) => ({
    algorithm: 'deny-overrides' as const,
    id,
    name: 'Reads',
    rules,
    ...(targets !== undefined && { targets }),
    version: 1,
  })

  function store(cacheTTL = 0) {
    const { db, raw } = makeEngine([])
    const errors: unknown[] = []
    const told: [string, string][] = []
    const adapter = adapterFor('sqlite', db)
    const engine = new IamEngine({
      adapter,
      cacheTTL,
      hooks: {
        onError: (err) => {
          errors.push(err)
        },
        onPolicyError: (err, policyId) => {
          told.push([
            policyId,
            metaOf(err as IamError<'IAM_POLICY_COMPILE_FAILED'>, 'IAM_POLICY_COMPILE_FAILED').detail,
          ])
        },
      },
      mode: 'production',
    })
    /** The first column of each row `sql` selects. */
    const column = (sql: string) =>
      raw
        .prepare(sql)
        .all()
        .map((row) => Object.values(row as object)[0])
    /**
     * A role written as 6.0.0 wrote it: the driver keeps the id as UTF-8, and the JSON keeps each escape. The adapter's
     * own save now refuses such a row.
     */
    const seedRole = (row: AccessControl.IRole<string, string, string, string>) =>
      raw
        .prepare('insert into iam_roles (id, name, permissions, inherits) values (?, ?, ?, ?)')
        .run(row.id, row.name, JSON.stringify(row.permissions), JSON.stringify(row.inherits ?? []))
    /** A policy written as 6.0.0 wrote it, likewise. */
    const seedPolicy = (row: AccessControl.IPolicy<string, string, string>) =>
      raw
        .prepare('insert into iam_policies (id, name, algorithm, rules, targets) values (?, ?, ?, ?, ?)')
        .run(
          row.id,
          row.name,
          row.algorithm,
          JSON.stringify(row.rules),
          row.targets === undefined ? null : JSON.stringify(row.targets),
        )
    /** A grant written as 6.0.0 wrote it through the adapter, whose own `assignRole` now refuses such text. */
    let grants = 0
    const seedGrant = (subjectId: string, roleId: string, scope?: string) =>
      raw
        .prepare('insert into iam_assignments (id, subject_id, role_id, scope) values (?, ?, ?, ?)')
        .run(`grant-${grants++}`, subjectId, roleId, scope ?? null)
    /** Each role's id and edges, by id. */
    const edges = async () => Object.fromEntries((await adapter.listRoles()).map((r) => [r.id, r.inherits ?? []]))
    return { adapter, column, edges, engine, errors, seedGrant, seedPolicy, seedRole, told }
  }

  it('x\\uD800 and x\\uDBFF do not read the grants and attributes SQLite keeps for x\\uFFFD', async () => {
    const { adapter, column, engine, errors } = store()
    await engine.admin.saveRole(admin)
    await engine.admin.assignRole('x\uFFFD', 'admin')
    await engine.admin.setAttributes('x\uFFFD', { tier: 'gold' })
    // What the store does with such an id, which is why the engine must not ask it.
    expect(column('select hex(subject_id) from iam_assignments')).toEqual(['78EFBFBD'])
    expect(await adapter.getSubjectRoles('x\uD800')).toEqual(['admin'])
    expect(await adapter.getSubjectAttributes('x\uDBFF')).toEqual({ tier: 'gold' })

    expect([await engine.can('x\uD800', 'delete', post), await engine.can('x\uDBFF', 'delete', post)]).toEqual([
      false,
      false,
    ])
    expect(errors.map((err) => hasIamErrorCode(err, 'IAM_VALIDATION_FAILED'))).toEqual([true, true])
    expect(await engine.can('x\uFFFD', 'delete', post)).toBe(true)
  })

  it('a deny on a role 6.0.0 saved as r\\uD800 reaches its holder: every check denies, and the row is named', async () => {
    const { adapter, column, engine, seedGrant, seedPolicy, seedRole, told } = store()
    // As 6.0.0 wrote it through the adapter: the role and its grant as `r\uFFFD`, the target as an escape.
    await adapter.saveRole(member)
    seedRole({ id: 'r\uD800', name: 'Lone', permissions: [{ action: 'write', resource: 'post' }] })
    seedPolicy(policy('no-lone', [read('deny', 'post')], { roles: ['r\uD800'] }))
    await adapter.assignRole('alice', 'member')
    seedGrant('alice', 'r\uD800')
    expect(column("select hex(id) from iam_roles where id <> 'member'")).toEqual(['72EFBFBD'])
    expect(column('select targets from iam_policies')).toEqual(['{"roles":["r\\ud800"]}'])
    expect(await adapter.getSubjectRoles('alice')).toEqual(['member', 'r\uFFFD'])

    expect(await engine.can('alice', 'read', post)).toBe(false)
    expect(told).toEqual([
      ['no-lone', expect.stringMatching(/^`targets\.roles\[0\]` is "r\\ud800", which is not well-formed text: /)],
    ])
    expect(await engine.can('alice', 'write', post)).toBe(false)
  })

  it('engine.admin refuses a policy saved as p\\uDBFF, which would replace the deny SQLite keeps as p\\uFFFD', async () => {
    const { adapter, engine, seedPolicy } = store()
    await adapter.saveRole(member)
    await adapter.assignRole('bob', 'member')
    // 6.0.0 kept this one as `p\uFFFD`, which is well-formed, so it still denies.
    seedPolicy(policy('p\uD800', [read('deny', 'post')], { roles: ['member'] }))
    expect(await engine.can('bob', 'read', post)).toBe(false)

    await expect(engine.admin.savePolicy(policy('p\uDBFF', [read('allow', 'comment')]))).rejects.toThrow(
      'IAM_VALIDATION_FAILED',
    )
    expect((await adapter.listPolicies()).map((p) => [p.id, p.rules[0]?.id])).toEqual([['p\uFFFD', 'deny-post']])
    expect(await engine.can('bob', 'read', post)).toBe(false)
  })

  it('revoke and delete still take away what 6.0.0 stored under such an id', async () => {
    const { adapter, column, engine, seedGrant, seedRole } = store()
    await adapter.saveRole(admin)
    seedRole({ id: 'r\uDBFF', name: 'Lone', permissions: [] })
    seedGrant('y\uD800', 'admin')
    seedGrant('y\uD800', 'r\uDBFF', 'org-1')
    expect(column('select hex(subject_id) from iam_assignments')).toEqual(['79EFBFBD', '79EFBFBD'])

    await engine.admin.revokeRole('y\uD800', 'admin')
    expect(await adapter.getSubjectRoles('y\uFFFD')).toEqual([])
    await engine.admin.deleteRole('r\uDBFF')
    expect((await adapter.listRoles()).map((r) => r.id)).toEqual(['admin'])
    expect(column('select count(*) from iam_assignments')).toEqual([0])
  })

  // SECURITY: the store takes the grant of x\uFFFD on a revoke by x\uD800, so the cached check for x\uFFFD must go too.
  it('revokeRole by x\\uD800 ends the cached check of x\\uFFFD, whose grant SQLite took', async () => {
    const { adapter, column, engine } = store(60_000)
    await adapter.saveRole(admin)
    await adapter.assignRole('x\uFFFD', 'admin')
    expect(await engine.can('x\uFFFD', 'delete', post)).toBe(true)

    await engine.admin.revokeRole('x\uD800', 'admin')
    expect(column('select count(*) from iam_assignments')).toEqual([0])
    expect(await engine.can('x\uFFFD', 'delete', post)).toBe(false)
  })

  it('deleteRole by r\\uD800 ends the cached checks of the holders of r\\uFFFD, the role SQLite deleted', async () => {
    const { adapter, engine } = store(60_000)
    await adapter.saveRole({ id: 'r\uFFFD', name: 'Lone', permissions: [] })
    await adapter.assignRole('alice', 'r\uFFFD')
    const allow = { ...read('allow', 'post'), actions: ['delete'] }
    await adapter.savePolicy(policy('allow-lone', [allow], { roles: ['r\uFFFD'] }))
    expect(await engine.can('alice', 'delete', post)).toBe(true)

    await engine.admin.deleteRole('r\uD800')
    expect(await adapter.listRoles()).toEqual([])
    expect(await engine.can('alice', 'delete', post)).toBe(false)
  })

  // SECURITY: an edge left to a deleted role re-attaches to a role saved again under its id.
  it('deleteRole by r\uD800 takes the edges to r\uFFFD, the role SQLite deleted, and no other edge', async () => {
    const { adapter, edges, engine } = store()
    await adapter.saveRole({ id: 'r\uFFFD', name: 'Parent', permissions: [{ action: 'read', resource: 'post' }] })
    await adapter.saveRole({ id: 'member', inherits: ['r\uFFFD'], name: 'Member', permissions: [] })
    await adapter.saveRole({ id: 'other', inherits: ['r', 'r\uFFFD\uFFFD', 'rx'], name: 'Other', permissions: [] })
    for (const id of ['r', 'rx', 'r\uFFFD\uFFFD']) await adapter.saveRole({ id, name: id, permissions: [] })
    await adapter.assignRole('bob', 'member')

    await engine.admin.deleteRole('r\uD800')
    expect(await edges()).toEqual({
      member: [],
      other: ['r', 'r\uFFFD\uFFFD', 'rx'],
      r: [],
      rx: [],
      'r\uFFFD\uFFFD': [],
    })
    await engine.admin.saveRole({ id: 'r\uFFFD', name: 'Again', permissions: [{ action: 'delete', resource: 'post' }] })
    expect(await engine.can('bob', 'delete', post)).toBe(false)
  })

  it('deleteRole by r\uFFFD takes an edge 6.0.0 kept as r\ud800 in its JSON, so the store reads again', async () => {
    const { column, edges, engine, seedRole } = store()
    seedRole(member)
    seedRole({ id: 'r\uD800', name: 'Lone', permissions: [] })
    seedRole({ id: 'staff', inherits: ['r\uD800', 'r'], name: 'Staff', permissions: [] })
    seedRole({ id: 'r', name: 'R', permissions: [] })
    seedRole({ id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'post' }] })
    await engine.admin.assignRole('carol', 'reader')
    expect(column("select inherits from iam_roles where id = 'staff'")).toEqual(['["r\\ud800","r"]'])
    // The edge is refused on read, so every check denies until it goes.
    expect(await engine.can('carol', 'read', post)).toBe(false)

    await engine.admin.deleteRole('r\uFFFD')
    expect((await edges()).staff).toEqual(['r'])
    expect(await engine.can('carol', 'read', post)).toBe(true)
  })
})

// SECURITY: deleteRole reads every role once, then writes each one that inherited the deleted role back without that
// edge. Up to 6.0.0 that write set `inherits` over whatever the row held by then, so an inherit an admin took away
// meanwhile came back, and with it the permissions of that parent.
// SECURITY: Node's node:sqlite binds a text whole but reads it back only up to its first U+0000. So in 6.0.0 a grant at
// `acme\u0000x`, a scope a user could choose, read back as one at `acme`, and every check allowed it there.
describe('text holding U+0000, against a real SQLite engine on node:sqlite', () => {
  const post = { attributes: {}, type: 'post' }
  const admin = { id: 'admin', name: 'Admin', permissions: [{ action: 'delete', resource: 'post' }] }

  function store() {
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    const engine = new IamEngine({ adapter, cacheTTL: 0, mode: 'production' })
    const count = () => Object.values(raw.prepare('select count(*) from iam_assignments').get() as object)[0]
    return { adapter, count, engine, raw }
  }

  it('a grant at acme\\u0000x is refused by engine.admin and by the adapter, so nothing is granted in acme', async () => {
    const { adapter, count, engine } = store()
    await engine.admin.saveRole(admin)
    const grants = [
      () => engine.admin.assignRole('mallory', 'admin', 'acme\u0000x'),
      () => engine.admin.assignRoles([{ roleId: 'admin', scope: 'acme\u0000x', subjectId: 'mallory' }]),
      () => adapter.assignRole('mallory', 'admin', 'acme\u0000x'),
      () => adapter.assignRoleMany([{ roleId: 'admin', scope: 'acme\u0000x', subjectId: 'mallory' }]),
      () => adapter.assignRole('mallory\u0000', 'admin', 'acme'),
      () => adapter.assignRole('\uFEFFmallory', 'admin', 'acme'),
    ]
    for (const grant of grants) {
      const err = await grant().then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')).toBe(true)
    }
    expect(count()).toBe(0)
    expect(await engine.can('mallory', 'delete', post, undefined, 'acme')).toBe(false)
  })

  it('CONTROL: a grant 6.0.0 stored that way reads back in acme, and a revoke by its exact text takes it', async () => {
    const { adapter, count, engine, raw } = store()
    await engine.admin.saveRole(admin)
    raw
      .prepare('insert into iam_assignments (id, subject_id, role_id, scope) values (?, ?, ?, ?)')
      .run('a1', 'mallory', 'admin', 'acme\u0000x')
    expect(await adapter.getSubjectScopedRoles('mallory')).toEqual([{ role: 'admin', scope: 'acme' }])
    await engine.admin.revokeRole('mallory', 'admin', 'acme')
    expect(count()).toBe(1)
    await engine.admin.revokeRole('mallory', 'admin', 'acme\u0000x')
    expect(count()).toBe(0)
    expect(await engine.can('mallory', 'delete', post, undefined, 'acme')).toBe(false)
  })
})

describe('deleteRole takes an inherits edge away without undoing a write made meanwhile, against a real SQLite engine', () => {
  const staff: AccessControl.IRole<string, string, string> = {
    description: '',
    id: 'staff',
    inherits: ['editor', 'viewer'],
    name: 'Staff',
    permissions: [
      { action: 'read', resource: 'comment' },
      { action: 'write', resource: 'comment' },
    ],
  }
  /** The rewrite's read: every role, with no `where`. */
  const isRewriteRead = (sql: string) => /^\s*select [^;]* from "iam_roles"\s*$/i.test(sql)
  const isRewrite = (sql: string) => /^\s*update "iam_roles" set [^;]*"inherits" = /i.test(sql)

  /** viewer, editor, and staff, which inherits both. The gates run another admin's write inside the rewrite. */
  async function seeded() {
    let onRead: (() => Promise<unknown>) | undefined
    let onWrite: ((params: readonly unknown[]) => void) | undefined
    const { db, raw } = makeEngine([], {
      after: async (sql) => {
        if (onRead === undefined || !isRewriteRead(sql)) return
        const write = onRead
        onRead = undefined
        await write()
      },
      before: (sql, params) => {
        if (isRewrite(sql)) onWrite?.(params)
      },
    })
    const adapter = adapterFor('sqlite', db)
    for (const r of [role('viewer', 'Viewer'), role('editor', 'Editor'), staff]) await adapter.saveRole(r)
    return {
      adapter,
      /** Runs `write` on the same database just before each write of the rewrite. */
      beforeEachRewrite: (write: (params: readonly unknown[]) => void) => {
        onWrite = write
      },
      /** Runs `write` once the rewrite has read the roles, before it writes any of them back. */
      onceTheRolesAreRead: (write: () => Promise<unknown>) => {
        onRead = write
      },
      raw,
    }
  }

  /**
   * How `run` settled, and what it warned. With no `onPolicyError` the report is a warning, whose label tells an
   * unfinished sweep from a malformed row, the one thing `onPolicyError` is not told.
   */
  async function warnedWhile(run: () => Promise<unknown>): Promise<{ outcome: string; warned: string[] }> {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    try {
      const outcome = await run().then(
        () => 'resolved',
        (err: unknown) => (err instanceof Error ? err.message : String(err)),
      )
      return { outcome, warned: warn.mock.calls.map((args) => args.join(' ')) }
    } finally {
      warn.mockRestore()
    }
  }

  // SECURITY: written back, the inherit the admin took away grants the parent's permissions again.
  it('keeps an inherit a saveRole took away meanwhile', async () => {
    const { adapter, onceTheRolesAreRead } = await seeded()
    onceTheRolesAreRead(() => adapter.saveRole({ ...staff, inherits: ['editor'] }))
    await adapter.deleteRole('editor')
    expect((await adapter.getRole('staff'))?.inherits ?? []).toEqual([])
  })

  it('CONTROL: keeps a permission a saveRole took away meanwhile', async () => {
    const { adapter, onceTheRolesAreRead } = await seeded()
    const fewer = { ...staff, permissions: [{ action: 'read', resource: 'comment' }] }
    onceTheRolesAreRead(() => adapter.saveRole(fewer))
    await adapter.deleteRole('editor')
    expect(await adapter.getRole('staff')).toEqual({ ...fewer, inherits: ['viewer'] })
  })

  it('CONTROL: does not store again a role another admin deleted meanwhile', async () => {
    const { adapter, onceTheRolesAreRead } = await seeded()
    onceTheRolesAreRead(() => adapter.deleteRole('staff'))
    await adapter.deleteRole('editor')
    expect((await adapter.listRoles()).map((r) => r.id)).toEqual(['viewer'])
  })

  it('reports a role that changed before each of five writes and rejects, once the others have lost the edge', async () => {
    const { adapter, beforeEachRewrite, raw } = await seeded()
    await adapter.saveRole({ ...role('lead', 'Lead'), inherits: ['editor'] })
    let writesOfStaff = 0
    // Another admin stores staff's parents just before each write of it, each time in the other order.
    beforeEachRewrite((params) => {
      if (!params.includes('staff')) return
      const parents = ++writesOfStaff % 2 === 1 ? '["viewer","editor"]' : '["editor","viewer"]'
      raw.prepare("update iam_roles set inherits = ? where id = 'staff'").run(parents)
    })
    const run = await warnedWhile(() => adapter.deleteRole('editor'))
    expect({
      ...run,
      lead: (await adapter.getRole('lead'))?.inherits ?? [],
      writesOfStaff,
    }).toEqual({
      lead: [],
      outcome:
        'IamDrizzleAdapter: role "staff" changed before each of 5 writes that would take away its inherits edge to ' +
        '"editor"',
      warned: [
        '[@gentleduck/iam:drizzle] unfinished sweep "roles:editor": the role was deleted but role "staff" may still ' +
          'inherit it: that row changed before each of 5 writes. Call deleteRole again.',
      ],
      writesOfStaff: 5,
    })
  })

  // The driver reads a byte that is not UTF-8 as U+FFFD, so the text the `UPDATE` compares never equals the stored one.
  // The row has not changed, so trying again cannot help.
  it('reports a row it cannot compare after one write, and says to save that role again', async () => {
    const { adapter, beforeEachRewrite, raw } = await seeded()
    // ["editor","view\xFFer"]
    const held = '5B22656469746F72222C2276696577FF6572225D'
    raw.exec(`update iam_roles set inherits = cast(X'${held}' as text) where id = 'staff'`)
    let writesOfStaff = 0
    beforeEachRewrite((params) => {
      if (params.includes('staff')) writesOfStaff++
    })
    const run = await warnedWhile(() => adapter.deleteRole('editor'))
    const stored = raw.prepare("select hex(inherits) as hex from iam_roles where id = 'staff'").get()
    expect({ ...run, stored: stored?.hex, writesOfStaff }).toEqual({
      outcome:
        'IamDrizzleAdapter: role "staff" could not be compared with what was read from it, so its inherits edge to ' +
        '"editor" was not taken away',
      warned: [
        '[@gentleduck/iam:drizzle] unfinished sweep "roles:editor": the role was deleted but role "staff" may still ' +
          'inherit it: that row does not compare equal to what was read from it. Save that role again, then call ' +
          'deleteRole again.',
      ],
      stored: held,
      writesOfStaff: 1,
    })
    // What the report says to do: saved again, the row holds UTF-8 text, and the edge goes.
    const read = await adapter.getRole('staff')
    if (read === null) throw new Error('staff is gone')
    await adapter.saveRole(read)
    await adapter.deleteRole('editor')
    expect((await adapter.getRole('staff'))?.inherits).toEqual(['view\uFFFDer'])
  })

  // A saveRole that changed staff just before the write and changed it back just after left the text read, so the
  // rewrite took the row for one it cannot compare, gave up, and left staff's edge to the deleted role.
  it('writes again a row changed and changed back around its write, and takes the edge away', async () => {
    let stage = 0
    const saved = (inherits: string, at: number) =>
      raw.prepare("update iam_roles set inherits = ?, updated_at = ? where id = 'staff'").run(inherits, at)
    const { db, raw } = makeEngine([], {
      after: (sql, params) => {
        if (isRewrite(sql) && params.includes('staff') && stage === 1) {
          stage = 2
          saved('["editor","viewer"]', 3_000)
        }
      },
      before: (sql, params) => {
        if (isRewrite(sql) && params.includes('staff') && stage === 0) {
          stage = 1
          saved('["viewer","editor"]', 2_000)
        }
      },
    })
    const adapter = adapterFor('sqlite', db)
    for (const r of [role('viewer', 'Viewer'), role('editor', 'Editor'), staff]) await adapter.saveRole(r)
    raw.exec("update iam_roles set updated_at = 1000 where id = 'staff'")

    const run = await warnedWhile(() => adapter.deleteRole('editor'))
    expect({ ...run, inherits: (await adapter.getRole('staff'))?.inherits, stage }).toEqual({
      inherits: ['viewer'],
      outcome: 'resolved',
      stage: 2,
      warned: [],
    })
  })

  // SECURITY: a role that keeps the edge gives its holders a role saved again under the deleted id.
  it('goes on past a role row it cannot read, and rejects with IAM_UNREADABLE_ROLE once the others lost the edge', async () => {
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db, () => {})
    for (const r of [role('viewer', 'Viewer'), role('editor', 'Editor')]) await adapter.saveRole(r)
    // Read before staff. Its `permissions` is not JSON, so the adapter cannot read the row.
    raw
      .prepare("insert into iam_roles (id, name, permissions, inherits) values (?, 'Broken', '[{\"action\":', ?)")
      .run('broken', '["editor"]')
    await adapter.saveRole(staff)
    const refused = await adapter.deleteRole('editor').then(
      () => false,
      (err: unknown) => hasIamErrorCode(err, 'IAM_UNREADABLE_ROLE'),
    )
    expect({ refused, staff: (await adapter.getRole('staff'))?.inherits ?? [] }).toEqual({
      refused: true,
      staff: ['viewer'],
    })
  })
})

/** `iam_roles` with its JSON columns in drizzle's `json` mode, as a table of your own may declare them for `'native'`. */
const JSON_MODE_ROLES = sqliteTable('iam_roles', {
  createdBy: text('created_by'),
  description: text('description'),
  id: text('id').primaryKey(),
  inherits: text('inherits', { mode: 'json' }).notNull(),
  metadata: text('metadata', { mode: 'json' }),
  name: text('name').notNull(),
  permissions: text('permissions', { mode: 'json' }).notNull(),
  scope: text('scope'),
  updatedBy: text('updated_by'),
})

// SECURITY: the rewrite writes a role row back only while the row still holds what was read from it. The reader takes
// `inherits` in more than one form, so the compare must take each of them too. A row it never matched kept its edge,
// and gave a role saved again under the deleted id to that role's holders.
describe.each([
  { form: 'a text column, in string mode', json: 'string', roles: iamRoles, stored: undefined },
  {
    form: "a column in drizzle's json mode, in native mode",
    json: 'native',
    roles: JSON_MODE_ROLES,
    stored: undefined,
  },
  {
    form: 'that column, as another writer spaced the list',
    json: 'native',
    roles: JSON_MODE_ROLES,
    stored: `'["editor", "viewer"]'`,
  },
  {
    form: 'that column, as a JSON string holding the list',
    json: 'native',
    roles: JSON_MODE_ROLES,
    stored: `json_quote('["editor", "viewer"]')`,
  },
  {
    form: 'that column, in string mode, which stores a JSON string',
    json: 'string',
    roles: JSON_MODE_ROLES,
    stored: undefined,
  },
] as const)('deleteRole against a real SQLite engine, with inherits in $form', ({ json, roles, stored }) => {
  const staff = { ...role('staff', 'Staff'), inherits: ['editor', 'viewer'] }

  /** viewer, editor, and staff, which inherits both, stored as the form says. */
  async function seeded() {
    let onRead: (() => Promise<unknown>) | undefined
    const { db, raw } = makeEngine([], {
      after: async (sql) => {
        if (onRead === undefined || !/^\s*select [^;]* from "iam_roles"\s*$/i.test(sql)) return
        const write = onRead
        onRead = undefined
        await write()
      },
    })
    const adapter = new IamDrizzleAdapter<string, string, string, string, IamDrizzle.AnyDrizzleDb, 'sqlite'>({
      db: db as IamDrizzle.AnyDrizzleDb,
      dialect: 'sqlite',
      json,
      ops: OPS as unknown as IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'sqlite'>['ops'],
      tables: { ...TABLES, roles } as unknown as IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'sqlite'>['tables'],
    })
    for (const r of [role('viewer', 'Viewer'), role('editor', 'Editor'), staff]) await adapter.saveRole(r)
    if (stored !== undefined) raw.exec(`update iam_roles set inherits = ${stored} where id = 'staff'`)
    return {
      adapter,
      /** Runs `write` once the rewrite has read the roles, before it writes any of them back. */
      onceTheRolesAreRead: (write: () => Promise<unknown>) => {
        onRead = write
      },
    }
  }

  const outcomeOf = (run: Promise<unknown>) =>
    run.then(
      () => 'resolved',
      (err: unknown) => (err instanceof Error ? err.message : String(err)),
    )

  it('takes the edge away, and deleteRole resolves', async () => {
    const { adapter } = await seeded()
    const outcome = await outcomeOf(adapter.deleteRole('editor'))
    expect({ outcome, staff: (await adapter.getRole('staff'))?.inherits ?? [] }).toEqual({
      outcome: 'resolved',
      staff: ['viewer'],
    })
  })

  it('keeps an inherit a saveRole took away meanwhile', async () => {
    const { adapter, onceTheRolesAreRead } = await seeded()
    onceTheRolesAreRead(() => adapter.saveRole({ ...staff, inherits: ['editor'] }))
    const outcome = await outcomeOf(adapter.deleteRole('editor'))
    expect({ outcome, staff: (await adapter.getRole('staff'))?.inherits ?? [] }).toEqual({
      outcome: 'resolved',
      staff: [],
    })
  })

  it('does not store again a role another admin deleted meanwhile', async () => {
    const { adapter, onceTheRolesAreRead } = await seeded()
    onceTheRolesAreRead(() => adapter.deleteRole('staff'))
    const outcome = await outcomeOf(adapter.deleteRole('editor'))
    expect({ outcome, roles: (await adapter.listRoles()).map((r) => r.id) }).toEqual({
      outcome: 'resolved',
      roles: ['viewer'],
    })
  })
})

/** The DDL above with the subject columns a table of your own may declare instead of exact text. */
const NOCASE_SUBJECTS_DDL = DDL.replace(
  'subject_id text not null, role_id',
  'subject_id text not null collate nocase, role_id',
).replace('subject_id text primary key not null, data', 'subject_id text primary key not null collate nocase, data')
const INTEGER_SUBJECTS_DDL = DDL.replace(
  'subject_id text not null, role_id',
  'subject_id integer not null, role_id',
).replace('subject_id text primary key not null, data', 'subject_id integer primary key not null, data')

// SECURITY: Postgres and SQLite compare ids as the column does. The shipped `text` compares exactly, while a table of
// your own may fold case (`collate nocase`, `citext`) or hold numbers. Reads and writes must then answer alike, or a
// write under another spelling saves over a bag the read did not find, and the deny that tests the bag lapses.
describe('a table of your own whose subject ids are not exact text, against a real SQLite engine', () => {
  const post = { attributes: {}, type: 'post' }
  const editor: AccessControl.IRole<string, string, string> = {
    id: 'editor',
    name: 'Editor',
    permissions: [{ action: 'delete', resource: 'post' }],
  }
  /** Allows everything, except to a subject whose attributes say it is suspended. */
  const noSuspended: AccessControl.IPolicy<string, string, string> = {
    algorithm: 'deny-overrides',
    id: 'no-suspended',
    name: 'No suspended',
    rules: [
      {
        actions: ['*'],
        conditions: { all: [{ field: 'subject.attributes.suspended', operator: 'eq', value: true }] },
        effect: 'deny',
        id: 'deny-suspended',
        priority: 0,
        resources: ['*'],
      },
      { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'allow-rest', priority: 0, resources: ['*'] },
    ],
  }
  const bags = (raw: DatabaseSync) =>
    raw
      .prepare('select subject_id, data from iam_subject_attrs')
      .all()
      .map((row) => ({ data: JSON.parse(String(row.data)), subject_id: row.subject_id }))

  it('the DDL of each table differs from the shipped one', () => {
    expect([NOCASE_SUBJECTS_DDL, INTEGER_SUBJECTS_DDL].map((ddl) => ddl === DDL)).toEqual([false, false])
  })

  it('with collate nocase, attributes set under another case merge into the bag, and its deny holds', async () => {
    const { db, raw } = makeEngine([], undefined, { ddl: NOCASE_SUBJECTS_DDL })
    const adapter = adapterFor('sqlite', db)
    const engine = new IamEngine({ adapter, cacheTTL: 0 })
    await engine.admin.saveRole(editor)
    await engine.admin.savePolicy(noSuspended)
    await engine.admin.assignRole('erin@example.com', 'editor')
    await engine.admin.setAttributes('erin@example.com', { suspended: true })

    await engine.admin.setAttributes('Erin@example.com', { plan: 'pro' })

    expect({
      bags: bags(raw),
      erinMayDelete: await engine.can('erin@example.com', 'delete', post),
      // The column folds case, so the other spelling is the same subject for reads as for writes.
      otherCase: {
        attrs: await adapter.getSubjectAttributes('Erin@example.com'),
        roles: await adapter.getSubjectRoles('Erin@example.com'),
      },
    }).toEqual({
      bags: [{ data: { plan: 'pro', suspended: true }, subject_id: 'erin@example.com' }],
      erinMayDelete: false,
      otherCase: { attrs: { plan: 'pro', suspended: true }, roles: ['editor'] },
    })
  })

  it('with an integer subject id, the grants and the bag of the id are read, and a later write merges', async () => {
    const { db, raw } = makeEngine([], undefined, { ddl: INTEGER_SUBJECTS_DDL })
    const adapter = adapterFor('sqlite', db)
    const engine = new IamEngine({ adapter, cacheTTL: 0 })
    await engine.admin.saveRole(editor)
    await engine.admin.savePolicy(noSuspended)
    await engine.admin.assignRole('42', 'editor')
    await engine.admin.setAttributes('42', { suspended: true })

    await engine.admin.setAttributes('42', { plan: 'pro' })

    expect({
      attrs: await adapter.getSubjectAttributes('42'),
      bags: bags(raw),
      mayDelete: await engine.can('42', 'delete', post),
      roles: await adapter.getSubjectRoles('42'),
    }).toEqual({
      attrs: { plan: 'pro', suspended: true },
      bags: [{ data: { plan: 'pro', suspended: true }, subject_id: 42 }],
      mayDelete: false,
      roles: ['editor'],
    })
  })

  // SECURITY: the mysql branch compares ids in JavaScript, as a MySQL table not yet migrated needs. A bag stored under
  // another case is then neither read as no bag, which would lift the deny, nor saved over.
  it('on the mysql dialect, a subject whose bag is stored under another case is refused, and so is its write', async () => {
    const { db, raw } = makeEngine([], undefined, { ddl: NOCASE_SUBJECTS_DDL })
    const adapter = adapterFor('mysql', db)
    await adapter.saveRole(editor)
    await adapter.savePolicy(noSuspended)
    await adapter.setSubjectAttributes('erin@example.com', { suspended: true })
    raw
      .prepare('insert into iam_assignments (id, subject_id, role_id) values (?, ?, ?)')
      .run('a1', 'Erin@example.com', 'editor')
    const engine = new IamEngine({ adapter, cacheTTL: 0 })
    const refusal = (call: Promise<unknown>) =>
      call.then(
        () => 'resolved',
        (err: unknown) => (hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : classify(err)),
      )

    expect({
      mayDelete: await engine.can('Erin@example.com', 'delete', post),
      read: await refusal(adapter.getSubjectAttributes('Erin@example.com')),
      write: await refusal(engine.admin.setAttributes('Erin@example.com', { plan: 'pro' })),
      bags: bags(raw),
    }).toEqual({
      mayDelete: false,
      read: { name: 'subjectId', reason: 'collides' },
      write: { name: 'subjectId', reason: 'collides' },
      bags: [{ data: { suspended: true }, subject_id: 'erin@example.com' }],
    })
  })

  // The mysql branch compares ids in JavaScript, which must still find an id its column holds as a number.
  it('on the mysql dialect, an integer subject id reads its rows, and a write merges into its bag', async () => {
    const { db, raw } = makeEngine([], undefined, { ddl: INTEGER_SUBJECTS_DDL })
    raw.exec(`
      insert into iam_roles (id, name, permissions) values ('editor', 'Editor', '[]');
      insert into iam_assignments (id, subject_id, role_id) values ('a1', 42, 'editor');
      insert into iam_subject_attrs (subject_id, data) values (42, '{"suspended":true}');
    `)
    const adapter = adapterFor('mysql', db)

    const write = await adapter.setSubjectAttributes('42', { plan: 'pro' }).then(() => 'resolved', classify)

    expect({
      attrs: await adapter.getSubjectAttributes('42'),
      bags: bags(raw),
      roles: await adapter.getSubjectRoles('42'),
      write,
    }).toEqual({
      attrs: { plan: 'pro', suspended: true },
      bags: [{ data: { plan: 'pro', suspended: true }, subject_id: 42 }],
      roles: ['editor'],
      write: 'resolved',
    })
  })
})

/** The DDL above with a grant scope that a table of your own may declare to ignore case. */
const NOCASE_SCOPE_DDL = DDL.replace(
  'role_id text not null, scope text,',
  'role_id text not null, scope text collate nocase,',
)
/** The shipped key on `iam_assignments`: two partial unique indexes. */
const GRANT_KEY = `create unique index uq_iam_assignments_subject_role_scope
  on iam_assignments (subject_id, role_id, scope) where scope is not null;
create unique index uq_iam_assignments_subject_role_global
  on iam_assignments (subject_id, role_id) where scope is null;`
/**
 * A table of your own with that NOCASE scope and one key over `coalesce(scope, '')`, as the shipped schema had before
 * 5.10.0. SQLite compares that expression as bytes, not as the column does.
 */
const NOCASE_SCOPE_COALESCE_KEY_DDL = NOCASE_SCOPE_DDL.replace(
  GRANT_KEY,
  `create unique index uq_iam_assignments_subject_role_scope
  on iam_assignments (subject_id, role_id, coalesce(scope, ''));`,
)
/** A table of your own with that NOCASE scope and no key on the grant. */
const NOCASE_SCOPE_KEYLESS_DDL = NOCASE_SCOPE_DDL.replace(GRANT_KEY, '')

// SECURITY: a scope column that ignores case, such as `collate nocase`, `citext` or a MySQL table not yet migrated,
// answers a move from `org-1` to `ORG-1` with the grant being moved at both scopes. Taken for a grant already held at
// the target, it was dropped as one, and the move took the role away.
describe('a scope move on a scope column that ignores case, against a real SQLite engine', () => {
  const grants = (raw: DatabaseSync) =>
    raw
      .prepare('select subject_id, role_id, scope, updated_by from iam_assignments order by rowid')
      .all()
      .map((row) => ({ role: row.role_id, scope: row.scope, subject: row.subject_id, updatedBy: row.updated_by }))
  const outcome = (call: Promise<boolean>) =>
    call.then(
      (moved) => moved,
      (err: unknown) => (hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : classify(err)),
    )

  it('each DDL differs from the shipped one', () => {
    const ddls = [NOCASE_SCOPE_DDL, NOCASE_SCOPE_COALESCE_KEY_DDL, NOCASE_SCOPE_KEYLESS_DDL]
    expect(ddls.map((ddl) => ddl === DDL)).toEqual([false, false, false])
    expect(new Set(ddls).size).toBe(3)
  })

  it('the shipped key takes the column NOCASE, so it holds the grant under one case of its scope', () => {
    const { raw } = makeEngine([], undefined, { ddl: NOCASE_SCOPE_DDL })
    raw.exec(`insert into iam_roles (id, name, permissions) values ('editor', 'Editor', '[]')`)
    raw.exec(`insert into iam_assignments (id, subject_id, role_id, scope) values ('a1', 'erin', 'editor', 'org-1')`)
    expect(() =>
      raw.exec(`insert into iam_assignments (id, subject_id, role_id, scope) values ('a2', 'erin', 'editor', 'ORG-1')`),
    ).toThrow(/UNIQUE constraint failed/)
  })

  // The mysql dialect stands for a MySQL table not yet migrated: it compares ids in JavaScript, the table does not.
  // The grant goes in as SQL, since SQLite has no `ON DUPLICATE KEY UPDATE` for the mysql grant insert.
  for (const dialect of ['sqlite', 'mysql'] as const) {
    it(`on the ${dialect} dialect, a move to another case of the scope keeps the grant, under the new case`, async () => {
      const { db, raw } = makeEngine([], undefined, { ddl: NOCASE_SCOPE_DDL })
      const adapter = adapterFor(dialect, db)
      await adapter.saveRole(role('editor', 'Editor'))
      raw.exec(`insert into iam_assignments (id, subject_id, role_id, scope) values ('a1', 'erin', 'editor', 'org-1')`)

      const moved = await outcome(adapter.updateAssignmentScope('erin', 'editor', 'org-1', 'ORG-1', 'admin-1'))

      expect({ grants: grants(raw), moved, scoped: await adapter.getSubjectScopedRoles('erin') }).toEqual({
        grants: [{ role: 'editor', scope: 'ORG-1', subject: 'erin', updatedBy: 'admin-1' }],
        moved: true,
        scoped: [{ role: 'editor', scope: 'ORG-1' }],
      })
    })
  }

  // That key compares `coalesce(scope, '')` as bytes, so this table of your own can hold the grant under both cases of
  // its scope. Both rows are then the grant, at either scope.
  it('on the sqlite dialect, with a key over coalesce(scope) holding both cases, that move refuses and deletes neither row', async () => {
    const { db, raw } = makeEngine([], undefined, { ddl: NOCASE_SCOPE_COALESCE_KEY_DDL })
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    raw.exec(`
      insert into iam_assignments (id, subject_id, role_id, scope) values ('a1', 'erin', 'editor', 'org-1');
      insert into iam_assignments (id, subject_id, role_id, scope) values ('a2', 'erin', 'editor', 'ORG-1');
    `)

    const moved = await outcome(adapter.updateAssignmentScope('erin', 'editor', 'org-1', 'ORG-1'))

    expect({ grants: grants(raw), moved }).toEqual({
      grants: [
        { role: 'editor', scope: 'org-1', subject: 'erin', updatedBy: null },
        { role: 'editor', scope: 'ORG-1', subject: 'erin', updatedBy: null },
      ],
      moved: 'threw: duplicate key',
    })
  })

  it('on the sqlite dialect, a table without the unique key keeps both rows of the grant through that move', async () => {
    expect(NOCASE_SCOPE_KEYLESS_DDL).not.toContain('uq_iam_assignments_subject_role')
    const { db, raw } = makeEngine([], undefined, { ddl: NOCASE_SCOPE_KEYLESS_DDL })
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    raw.exec(`
      insert into iam_assignments (id, subject_id, role_id, scope) values ('a1', 'erin', 'editor', 'org-1');
      insert into iam_assignments (id, subject_id, role_id, scope) values ('a2', 'erin', 'editor', 'ORG-1');
    `)

    const moved = await outcome(adapter.updateAssignmentScope('erin', 'editor', 'org-1', 'ORG-1'))

    expect({ grants: grants(raw), moved }).toEqual({
      grants: [
        { role: 'editor', scope: 'ORG-1', subject: 'erin', updatedBy: null },
        { role: 'editor', scope: 'ORG-1', subject: 'erin', updatedBy: null },
      ],
      moved: true,
    })
  })

  it('CONTROL: a move onto a grant held under another case of the target scope drops the source row', async () => {
    const { db, raw } = makeEngine([], undefined, { ddl: NOCASE_SCOPE_DDL })
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    await adapter.assignRole('erin', 'editor', 'org-1')
    await adapter.assignRole('erin', 'editor', 'ORG-2')

    const moved = await outcome(adapter.updateAssignmentScope('erin', 'editor', 'org-1', 'org-2'))

    expect({ grants: grants(raw), moved }).toEqual({
      grants: [{ role: 'editor', scope: 'ORG-2', subject: 'erin', updatedBy: null }],
      moved: true,
    })
  })
})

// SECURITY: SQLite checks a foreign key only on a connection that turns the checks on, and `bun:sqlite` and the
// `sqlite3` shell leave them off. The grants of a deleted role must go with it, and a grant of a role that is not
// stored must be refused, either way: otherwise a role recreated under an old id goes to its old holders again.
for (const foreignKeys of [true, false]) {
  runAdapterCompliance(
    `IamDrizzleAdapter @ real SQLite (foreign keys ${foreignKeys ? 'on' : 'off'})`,
    () => adapterFor('sqlite', makeEngine([], undefined, { ddl: DDL_WITH_ROLE_KEY, foreignKeys }).db),
    { supports: OPTIONAL_SUPPORT.IamDrizzleAdapter },
  )
}

// SECURITY: SQLite keeps text as UTF-8, as MySQL does, so half of a surrogate pair is kept as U+FFFD and a `WHERE` by
// `r\uD800` reaches the row kept as `r\uFFFD`: the same row, not another spelling. The mysql dialect compares ids again
// in JavaScript, for a MySQL table not yet migrated, and a delete by the form 6.0.0 saved must still take that row. A
// read by half of a pair still names no row, and another case is still another spelling.
describe('on the mysql dialect, an id with half of a surrogate pair, against a real SQLite engine', () => {
  const NOCASE_IDS_DDL = DDL.replace(
    'create table iam_policies (\n  id text primary key not null,',
    'create table iam_policies (\n  id text primary key not null collate nocase,',
  ).replace(
    'create table iam_roles (\n  id text primary key not null,',
    'create table iam_roles (\n  id text primary key not null collate nocase,',
  )
  const ids = (raw: DatabaseSync, table: 'iam_policies' | 'iam_roles') =>
    raw
      .prepare(`select id from ${table} order by id`)
      .all()
      .map((row) => (row as { id: string }).id)
  const refusal = (call: Promise<unknown>) =>
    call.then(
      () => 'resolved',
      (err: unknown) => (hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : String(err)),
    )

  /**
   * The real SQLite of {@link makeEngine}, standing for MySQL. Of the mysql dialect's statements SQLite cannot run, the
   * role rewrite's cast of `inherits` to `utf8mb4` text reads the column itself, which SQLite holds as text, and the
   * question about the connection's character sets is answered as a utf8mb4 connection answers it.
   */
  function mysqlOnSqlite(ddl: string) {
    const raw = new DatabaseSync(':memory:', { enableForeignKeyConstraints: true })
    raw.exec(ddl)
    const db = drizzle(async (sql, params, method) => {
      if (sql.includes('@@character_set_client')) return { rows: [['utf8mb4', 'utf8mb4', 'utf8mb4']] }
      const stmt = raw.prepare(sql.replaceAll('cast("inherits" as char character set utf8mb4)', '"inherits"'))
      if (method === 'run') {
        stmt.run(...(params as never[]))
        return { rows: [] }
      }
      const rows = stmt.all(...(params as never[])).map((r) => Object.values(r as object))
      return { rows: method === 'get' ? (rows[0] ?? []) : rows }
    })
    return { db, raw }
  }

  async function stored(ddl = DDL) {
    const { db, raw } = mysqlOnSqlite(ddl)
    const adapter = adapterFor('mysql', db)
    for (const id of ['r\uFFFD', 'r']) await adapter.saveRole({ id, name: 'R', permissions: [] })
    for (const id of ['p\uFFFD', 'p']) {
      await adapter.savePolicy({ algorithm: 'deny-overrides', id, name: 'P', rules: [], version: 1 })
    }
    return { adapter, raw }
  }

  it('the DDL above makes the ids ignore case', () => {
    expect(NOCASE_IDS_DDL.match(/primary key not null collate nocase/g)?.length).toBe(2)
  })

  it('deleteRole and deletePolicy by r\\uD800 and p\\uD800 take the rows kept as r\\uFFFD and p\\uFFFD, and no other', async () => {
    const { adapter, raw } = await stored()
    await adapter.deleteRole('r\uD800')
    await adapter.deletePolicy('p\uD800')
    expect({ policies: ids(raw, 'iam_policies'), roles: ids(raw, 'iam_roles') }).toEqual({
      policies: ['p'],
      roles: ['r'],
    })
  })

  it('R\\uD800 and P\\uD800 are still other spellings of r\\uFFFD and p\\uFFFD where ids ignore case', async () => {
    const { adapter, raw } = await stored(NOCASE_IDS_DDL)
    expect({
      policy: await refusal(adapter.deletePolicy('P\uD800')),
      role: await refusal(adapter.deleteRole('R\uD800')),
      stored: { policies: ids(raw, 'iam_policies'), roles: ids(raw, 'iam_roles') },
    }).toEqual({
      policy: { name: 'id', reason: 'collides' },
      role: { name: 'id', reason: 'collides' },
      stored: { policies: ['p', 'p\uFFFD'], roles: ['r', 'r\uFFFD'] },
    })
  })

  it('getRole and getPolicy by r\\uD800 and p\\uD800 answer null, while r\\uFFFD and p\\uFFFD read the rows', async () => {
    const { adapter } = await stored()
    expect({
      halfPair: [await adapter.getRole('r\uD800'), await adapter.getPolicy('p\uD800')],
      kept: [(await adapter.getRole('r\uFFFD'))?.id, (await adapter.getPolicy('p\uFFFD'))?.id],
    }).toEqual({ halfPair: [null, null], kept: ['r\uFFFD', 'p\uFFFD'] })
  })
})

// SECURITY: the engine takes a `fromScope` with half of a surrogate pair as a lookup, as a revoke is, so it can name a
// grant 6.0.0 wrote that way. SQLite keeps it at U+FFFD, as MySQL does, and the move's `DELETE` and `UPDATE` reach
// that grant, so it is the grant asked for, as the sqlite dialect, which compares nothing again, already moves it.
describe('on the mysql dialect, a scope move from half of a surrogate pair, against a real SQLite engine', () => {
  const grantAt = (raw: DatabaseSync, id: string, scope: string) =>
    raw
      .prepare('insert into iam_assignments (id, subject_id, role_id, scope) values (?, ?, ?, ?)')
      .run(id, 'u', 'editor', scope)
  const scopes = (raw: DatabaseSync) =>
    raw
      .prepare('select scope from iam_assignments order by scope')
      .all()
      .map((row) => (row as { scope: string }).scope)

  async function stored(ddl = DDL) {
    const { db, raw } = makeEngine([], undefined, { ddl })
    const adapter = adapterFor('mysql', db)
    await adapter.saveRole({ id: 'editor', name: 'Editor', permissions: [] })
    grantAt(raw, 'a1', 'org\uFFFD')
    return { adapter, raw }
  }

  it('a move from org\\uD800 to org-2 moves the grant kept at org\\uFFFD', async () => {
    const { adapter, raw } = await stored()
    expect({
      moved: await adapter.updateAssignmentScope('u', 'editor', 'org\uD800', 'org-2'),
      scopes: scopes(raw),
    }).toEqual({
      moved: true,
      scopes: ['org-2'],
    })
  })

  it('ORG\\uD800 is still another spelling of org\\uFFFD where the scope column ignores case', async () => {
    const { adapter, raw } = await stored(NOCASE_SCOPE_DDL)
    expect({
      moved: await adapter.updateAssignmentScope('u', 'editor', 'ORG\uD800', 'org-2'),
      scopes: scopes(raw),
    }).toEqual({
      moved: false,
      scopes: ['org\uFFFD'],
    })
  })

  it.each(['org-2', 'org\uFFFD'])('when %s already holds the grant, the move ends with one grant there', async (to) => {
    const { adapter, raw } = await stored()
    if (to !== 'org\uFFFD') grantAt(raw, 'a2', to)
    expect({ moved: await adapter.updateAssignmentScope('u', 'editor', 'org\uD800', to), scopes: scopes(raw) }).toEqual(
      {
        moved: true,
        scopes: [to],
      },
    )
  })
})

describe('a grant that ends while its subject loads, against a real SQLite engine', () => {
  afterEach(() => {
    vi.useRealTimers()
  })

  it('is cached no longer than its end, though the load read it as live', async () => {
    const START = Date.UTC(2027, 0, 1)
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(START)
    let armed = false
    let reads = 0
    const { db } = makeEngine([], {
      before: async (sql) => {
        // The second read of the grants in a load is the boundary's. The grant ends while it runs.
        if (!armed || !/^select .* from "iam_assignments"/i.test(sql) || ++reads !== 2) return
        await new Promise((resolve) => setTimeout(resolve, 5))
        vi.setSystemTime(START + 20)
      },
    })
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    await adapter.assignRole('alice', 'editor', undefined, { expiresAt: new Date(START + 10) })
    const engine = new IamEngine({ adapter, cacheTTL: 60_000 })
    const post = { attributes: {}, id: 'p1', type: 'post' }
    armed = true

    expect(await engine.can('alice', 'read', post), 'the grant was live when the load began').toBe(true)
    expect(Date.now()).toBe(START + 20)
    expect(await engine.can('alice', 'read', post), 'the grant ended 10 ms ago').toBe(false)
  })

  it('is not cached when it ends in the tick between the clock of the roles read and the boundary read', async () => {
    const START = Date.UTC(2027, 0, 1)
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(START)
    const { db } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    await adapter.assignRole('alice', 'editor', undefined, { expiresAt: new Date(START + 1) })
    // The engine asks for the attributes between the roles read and the boundary read, each of which reads the clock
    // as it is called. The clock ticks there.
    const attributes = adapter.getSubjectAttributes.bind(adapter)
    let armed = true
    adapter.getSubjectAttributes = (subjectId, opts) => {
      if (armed) vi.setSystemTime(START + 1)
      armed = false
      return attributes(subjectId, opts)
    }
    const engine = new IamEngine({ adapter, cacheTTL: 60_000 })
    const post = { attributes: {}, id: 'p1', type: 'post' }

    expect(await engine.can('alice', 'read', post), 'the roles read counted the grant live').toBe(true)
    expect(await engine.can('alice', 'read', post), 'the grant ended at the tick').toBe(false)
  })
})

describe('re-assigning a held grant with another window or other attributes, against a real SQLite engine', () => {
  const held = (err: unknown) => {
    expect((err as IamError).code).toBe('IAM_ASSIGN_GRANT_HELD')
    return metaOf(err as IamError<'IAM_ASSIGN_GRANT_HELD'>, 'IAM_ASSIGN_GRANT_HELD').fields
  }
  const stored = (raw: DatabaseSync) =>
    raw.prepare('select subject_id, role_id, scope, starts_at, expires_at, attributes from iam_assignments').all()

  it.each([
    ['an end, on a grant that has none', {}, { expiresAt: new Date(Date.now() + HOUR) }, ['expiresAt']],
    ['no end, on a grant that has one', { expiresAt: new Date(Date.now() + HOUR) }, {}, ['expiresAt']],
    [
      'another end',
      { expiresAt: new Date(Date.now() + 2 * HOUR) },
      { expiresAt: new Date(Date.now() + HOUR) },
      ['expiresAt'],
    ],
    ['a start ahead, on a grant already live', {}, { startsAt: new Date(Date.now() + HOUR) }, ['startsAt']],
    [
      'other attributes',
      { attributes: { department: 'sales' } },
      { attributes: { department: 'eng' } },
      ['attributes'],
    ],
    ['no attributes, on a grant that has some', { attributes: { department: 'sales' } }, {}, ['attributes']],
  ])('assignRole refuses %s and keeps the grant as it was', async (_label, first, again, fields) => {
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    await adapter.assignRole('sub-1', 'editor', 'org-1', first)
    const before = stored(raw)

    const err = await adapter.assignRole('sub-1', 'editor', 'org-1', again).catch((e: unknown) => e)

    expect(held(err)).toEqual(fields)
    expect(stored(raw)).toEqual(before)
  })

  it('assignRoleMany refuses before it writes any row of the batch', async () => {
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    await adapter.saveRole(role('viewer', 'Viewer'))
    await adapter.assignRole('bob', 'editor')
    await assignEnded(adapter, 'carol', 'editor')
    const before = stored(raw)

    const err = await adapter
      .assignRoleMany([
        { roleId: 'viewer', subjectId: 'alice' },
        { roleId: 'editor', subjectId: 'carol' },
        { opts: { expiresAt: new Date(Date.now() + HOUR) }, roleId: 'editor', subjectId: 'bob' },
      ])
      .catch((e: unknown) => e)

    expect(held(err)).toEqual(['expiresAt'])
    // Not alice's grant, nor carol's elapsed one cleared.
    expect(stored(raw)).toEqual(before)
  })

  it('assignRoleMany refuses two rows of one grant that ask for different windows', async () => {
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))

    const err = await adapter
      .assignRoleMany([
        { roleId: 'editor', subjectId: 'bob' },
        { opts: { expiresAt: new Date(Date.now() + HOUR) }, roleId: 'editor', subjectId: 'bob' },
      ])
      .catch((e: unknown) => e)

    expect(held(err)).toEqual(['expiresAt'])
    expect(stored(raw)).toEqual([])
  })

  it('refuses a grant another writer stored with another end after the read, though the row was written', async () => {
    let armed = false
    const { db, raw } = makeEngine([], {
      before: (sql) => {
        if (!armed || !/^insert into "iam_assignments"/i.test(sql)) return
        armed = false
        raw
          .prepare(
            'insert into iam_assignments (id, subject_id, role_id, expires_at, created_at, updated_at) values (?, ?, ?, ?, 0, 0)',
          )
          .run('racer', 'bob', 'editor', Date.now() + 2 * HOUR)
      },
    })
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    armed = true

    const err = await adapter
      .assignRole('bob', 'editor', undefined, { expiresAt: new Date(Date.now() + HOUR) })
      .catch((e: unknown) => e)

    expect(held(err)).toEqual(['expiresAt'])
  })

  it('refuses the same race in a batch, for the row RETURNING did not name', async () => {
    let armed = false
    const { db, raw } = makeEngine([], {
      before: (sql) => {
        if (!armed || !/^insert into "iam_assignments"/i.test(sql)) return
        armed = false
        raw
          .prepare(
            'insert into iam_assignments (id, subject_id, role_id, expires_at, created_at, updated_at) values (?, ?, ?, ?, 0, 0)',
          )
          .run('racer', 'bob', 'editor', Date.now() + 2 * HOUR)
      },
    })
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    armed = true

    const err = await adapter
      .assignRoleMany([
        { roleId: 'editor', subjectId: 'alice' },
        { opts: { expiresAt: new Date(Date.now() + HOUR) }, roleId: 'editor', subjectId: 'bob' },
      ])
      .catch((e: unknown) => e)

    expect(held(err)).toEqual(['expiresAt'])
  })

  it('takes a new window once the grant is revoked, inside a transaction', async () => {
    const { db } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    await adapter.assignRole('bob', 'editor')
    const engine = new IamEngine({ adapter, cacheTTL: 0 })

    await engine.admin.revokeRole('bob', 'editor')
    await engine.admin.assignRole('bob', 'editor', undefined, { startsAt: new Date(Date.now() + HOUR) })

    expect(await adapter.getSubjectRoles('bob')).toEqual([])
  })
})

describe('a batch of two spellings of one subject, on the mysql dialect over a column that folds, against a real SQLite engine', () => {
  // `collate nocase` stands in for MySQL's `utf8mb4_0900_ai_ci`. MySQL's own questions are answered as MySQL would.
  const folding: IGates = {
    answer: (sql) => (sql.includes('information_schema') ? [['utf8mb4', 'utf8mb4_0900_ai_ci']] : undefined),
    rewrite: (sql) => sql.replaceAll(/convert\((.+?) using utf8mb4\) collate utf8mb4_0900_ai_ci/g, '$1 collate nocase'),
  }
  const rows = (raw: DatabaseSync) => raw.prepare('select subject_id, role_id from iam_assignments').all()

  // SECURITY: nothing is stored for either spelling, so the check of stored rows passes both. The batch wrote the ban
  // under `ALICE`, which no read for `alice` takes, so it never applied.
  it('refuses it before any write, though nothing of either is stored', async () => {
    const { db, raw } = makeEngine([], folding, { ddl: NOCASE_SUBJECTS_DDL })
    const adapter = adapterFor('mysql', db)
    await raw.exec(
      "insert into iam_roles (id, name, permissions) values ('editor', 'Editor', '[]'), ('banned', 'Banned', '[]')",
    )

    const err = await adapter
      .assignRoleMany([
        { roleId: 'editor', subjectId: 'alice' },
        { roleId: 'banned', subjectId: 'ALICE' },
      ])
      .catch((e: unknown) => e)

    expect(hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') && err.meta).toEqual({
      name: 'subjectId',
      reason: 'collides',
    })
    expect(rows(raw)).toEqual([])
  })

  it('CONTROL: asks nothing more of a batch of one subject', async () => {
    const log: string[] = []
    const { db } = makeEngine(log, folding, { ddl: NOCASE_SUBJECTS_DDL })
    const adapter = adapterFor('mysql', db)
    await adapter
      .assignRoleMany([
        { roleId: 'editor', subjectId: 'alice' },
        { roleId: 'banned', subjectId: 'alice' },
      ])
      .catch(() => undefined)
    expect(log.filter((sql) => sql.includes('information_schema') || sql.includes('group by'))).toEqual([])
  })
})

// SECURITY: a save on the mysql dialect refuses an id while another spelling of it is stored, on a table that still
// folds. An import that brought `p1` and `P1`, or `EDITOR` where `editor` was stored, stopped at that save, with the
// rows before it written, and in replace mode after its first deletes.
describe('an import of ids the column takes for one, on the mysql dialect over a column that folds, against a real SQLite engine', () => {
  // `collate nocase` stands in for MySQL's `utf8mb4_0900_ai_ci`, as for the batch above.
  const NOCASE_IDS_DDL = DDL.replace(
    'create table iam_policies (\n  id text primary key not null,',
    'create table iam_policies (\n  id text primary key not null collate nocase,',
  ).replace(
    'create table iam_roles (\n  id text primary key not null,',
    'create table iam_roles (\n  id text primary key not null collate nocase,',
  )
  const folding: IGates = {
    answer: (sql) => (sql.includes('information_schema') ? [['utf8mb4', 'utf8mb4_0900_ai_ci']] : undefined),
    rewrite: (sql) =>
      sql
        .replaceAll(/convert\((.+?) using utf8mb4\) collate utf8mb4_0900_ai_ci/g, '$1 collate nocase')
        .replaceAll('cast("inherits" as char character set utf8mb4)', '"inherits"'),
  }
  const policy = (id: string): AccessControl.IPolicy<string, string, string> => ({
    algorithm: 'deny-overrides',
    id,
    name: id,
    rules: [],
  })
  const role = (id: string): AccessControl.IRole<string, string, string> => ({ id, name: id, permissions: [] })
  const snapshot = (policies: unknown[], roles: unknown[]) => ({ policies, roles, schemaVersion: 1 }) as never
  const meta = (call: Promise<unknown>) =>
    call.then(
      () => 'resolved',
      (err: unknown) => (hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : String(err)),
    )

  it.each(['merge', 'replace'] as const)(
    'in %s mode, refuses two ids of the snapshot, or one and a stored id, before any write',
    async (mode) => {
      const { db, raw } = makeEngine([], folding, { ddl: NOCASE_IDS_DDL })
      const adapter = adapterFor('mysql', db)
      await adapter.saveRole(role('editor'))
      await adapter.savePolicy(policy('kept'))
      const engine = new IamEngine({ adapter })
      const rows = () =>
        raw.prepare("select 'policy ' || id as id from iam_policies union all select id from iam_roles").all()
      const before = rows()
      expect({
        inSnapshot: await meta(engine.admin.import(snapshot([policy('p1'), policy('P1')], [role('editor')]), { mode })),
        stored: await meta(engine.admin.import(snapshot([policy('p2')], [role('EDITOR')]), { mode })),
      }).toEqual({
        inSnapshot: { name: 'policies[1].id', reason: 'collides', with: 'policies[0].id' },
        stored: { name: 'roles[0].id', reason: 'collides', with: 'stored' },
      })
      expect(rows()).toEqual(before)
    },
  )

  it('CONTROL: imports the same ids on the sqlite dialect, whose column compares them exactly', async () => {
    const { db, raw } = makeEngine([])
    const engine = new IamEngine({ adapter: adapterFor('sqlite', db) })
    await engine.admin.import(snapshot([policy('p1'), policy('P1')], []))
    expect(
      raw
        .prepare('select id from iam_policies order by id')
        .all()
        .map((r) => r.id),
    ).toEqual(['P1', 'p1'])
  })
})

// SECURITY: bun:sqlite binds half of a surrogate pair as the three bytes `ED A0 80` to `ED BF BF`, not as U+FFFD, and
// every SQLite driver reads them back as three U+FFFD. So a role 6.0.0 saved as `r\uD800` on bun:sqlite lists as
// `r\uFFFD\uFFFD\uFFFD`, its grants work, and a revoke or a delete by that id, or by `r\uFFFD`, matched nothing and
// reported success while the holder kept the role. The rows are written here with those bytes, as bun:sqlite wrote them.
describe('rows bun:sqlite wrote with half a surrogate pair, against a real SQLite engine', () => {
  const HALF = 'ED A0 80'.replaceAll(' ', '')
  const LISTED = '\uFFFD\uFFFD\uFFFD'
  const text = (prefix: string) => `cast(x'${Buffer.from(prefix, 'utf8').toString('hex')}${HALF}' as text)`
  function store() {
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    raw.exec(`
      insert into iam_roles (id, name, permissions) values (${text('r')}, 'Lone', '[{"action":"delete","resource":"post"}]');
      insert into iam_roles (id, name, permissions, inherits) values ('manager', 'Manager', '[]', '["r\\ud800"]');
      insert into iam_roles (id, name, permissions) values ('editor', 'Editor', '[{"action":"read","resource":"post"}]');
      insert into iam_policies (id, name, rules) values (${text('p')}, 'Lone', '[]');
      insert into iam_assignments (id, subject_id, role_id) values ('a1', 'dan', ${text('r')});
      insert into iam_assignments (id, subject_id, role_id) values ('a2', ${text('gil')}, 'editor');
      insert into iam_assignments (id, subject_id, role_id, scope) values ('a3', 'eve', 'editor', ${text('org')});
    `)
    const grants = () =>
      raw
        .prepare('select id from iam_assignments order by id')
        .all()
        .map((r) => r.id)
    return { adapter, grants, raw }
  }

  it('CONTROL: the store lists them as three U+FFFD, and the grant reads back under that id', async () => {
    const { adapter } = store()
    expect((await adapter.listRoles()).map((r) => r.id)).toContain(`r${LISTED}`)
    expect((await adapter.listPolicies()).map((p) => p.id)).toEqual([`p${LISTED}`])
    expect(await adapter.getSubjectRoles('dan')).toEqual([`r${LISTED}`])
  })

  it('revokeRole by the role id as listed revokes the grant', async () => {
    const { adapter, grants } = store()
    await adapter.revokeRole('dan', `r${LISTED}`)
    expect([grants(), await adapter.getSubjectRoles('dan')]).toEqual([['a2', 'a3'], []])
  })

  it('revokeRole by the subject id and the scope as listed revokes those grants', async () => {
    const { adapter, grants } = store()
    await adapter.revokeRole(`gil${LISTED}`, 'editor')
    await adapter.revokeRole('eve', 'editor', `org${LISTED}`)
    expect(grants()).toEqual(['a1'])
  })

  it('revokeRoleMany by the ids as listed revokes them and credits each', async () => {
    const { adapter, grants } = store()
    expect(
      await adapter.revokeRoleMany([
        { roleId: `r${LISTED}`, subjectId: 'dan' },
        { roleId: 'editor', subjectId: `gil${LISTED}` },
        { roleId: 'editor', scope: `org${LISTED}`, subjectId: 'eve' },
      ]),
    ).toEqual([0, 1, 2])
    expect(grants()).toEqual([])
  })

  it('deleteRole by the id as listed deletes the role, its grants and the inherits edges that name it', async () => {
    const { adapter, grants, raw } = store()
    await adapter.deleteRole(`r${LISTED}`)
    expect({
      grants: grants(),
      manager: raw.prepare("select inherits from iam_roles where id = 'manager'").get()?.inherits,
      roles: (await adapter.listRoles()).map((r) => r.id),
    }).toEqual({ grants: ['a2', 'a3'], manager: '[]', roles: ['manager', 'editor'] })
  })

  it('deletePolicy by the id as listed deletes the policy', async () => {
    const { adapter } = store()
    await adapter.deletePolicy(`p${LISTED}`)
    expect(await adapter.listPolicies()).toEqual([])
  })

  it('CONTROL: a revoke by another id that holds U+FFFD reaches none of them', async () => {
    const { adapter, grants } = store()
    await adapter.revokeRole('dan', `r${LISTED}x`)
    await adapter.revokeRole('dan', 'r\uFFFD')
    await adapter.deleteRole(`q${LISTED}`)
    expect([grants(), (await adapter.listRoles()).length]).toEqual([['a1', 'a2', 'a3'], 3])
  })

  // A driver that binds the half as U+FFFD, as node:sqlite and better-sqlite3 do, reached none of them by it either.
  it('a revoke and a delete by the half itself reach the rows bun:sqlite wrote for it', async () => {
    const { adapter, grants } = store()
    await adapter.revokeRole('dan', 'r\uD800')
    await adapter.revokeRole('gil\uD800', 'editor')
    await adapter.revokeRole('eve', 'editor', 'org\uD800')
    expect(grants()).toEqual([])
    await adapter.deletePolicy('p\uD800')
    await adapter.deleteRole('r\uD800')
    expect([await adapter.listPolicies(), (await adapter.listRoles()).map((r) => r.id)]).toEqual([
      [],
      ['manager', 'editor'],
    ])
  })

  // SECURITY: `r\uD800` and `r\uDBFF` both read back as `r` and three U+FFFD, and both are kept as U+FFFD where a store
  // keeps text as UTF-8. Deleting one took the `inherits` edge to the other, which bun:sqlite keeps as a role of its own.
  it('deleteRole leaves an edge to another role whose bytes are stored', async () => {
    const { adapter, raw } = store()
    raw.exec(`
      insert into iam_roles (id, name, permissions) values (cast(x'72EDAFBF' as text), 'Other', '[]');
      insert into iam_roles (id, name, permissions, inherits) values ('keeper', 'Keeper', '[]', '["r\\udbff"]');
    `)
    await adapter.deleteRole('r\uD800')
    const inherits = (id: string) => raw.prepare('select inherits from iam_roles where id = ?').get(id)?.inherits
    expect({
      keeper: inherits('keeper'),
      manager: inherits('manager'),
      roles: raw
        .prepare('select hex(id) as h from iam_roles order by h')
        .all()
        .map((r) => r.h),
    }).toEqual({
      keeper: '["r\\udbff"]',
      manager: '[]',
      roles: ['656469746F72', '6B6565706572', '6D616E61676572', '72EDAFBF'],
    })
  })

  // SECURITY: the first call deletes the role, then its edges. When the sweep stops partway, a second call finds no role
  // row to learn the edge's form from, and left the edge.
  it('a deleteRole run again after its sweep failed still takes the edge', async () => {
    const { adapter, raw } = store()
    raw.exec(
      "create trigger busy before update on iam_roles when old.id = 'manager' begin select raise(abort, 'busy'); end",
    )
    await expect(adapter.deleteRole(`r${LISTED}`)).rejects.toThrow()
    raw.exec('drop trigger busy')
    await adapter.deleteRole(`r${LISTED}`)
    expect(raw.prepare("select inherits from iam_roles where id = 'manager'").get()?.inherits).toBe('[]')
  })

  // SECURITY: a delete reaches every row its id names. Where two stored forms read back as one id, one call removed
  // both, and one of them may be a deny another policy relies on. It is refused, and each form can be named on its own.
  it('refuses a delete or a revoke whose id names two stored forms, before any write', async () => {
    const { adapter, grants, raw } = store()
    raw.exec(`
      insert into iam_roles (id, name, permissions) values ('r' || char(65533, 65533, 65533), 'Kept', '[]');
      insert into iam_policies (id, name, rules) values ('p' || char(65533, 65533, 65533), 'Kept', '[]');
      insert into iam_assignments (id, subject_id, role_id) values ('a4', 'dan', 'r' || char(65533, 65533, 65533));
    `)
    const refused = async (call: Promise<unknown>) =>
      call.then(
        () => 'done',
        (err: unknown) => (hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : String(err)),
      )
    expect({
      deletePolicy: await refused(adapter.deletePolicy(`p${LISTED}`)),
      deleteRole: await refused(adapter.deleteRole(`r${LISTED}`)),
      revokeRole: await refused(adapter.revokeRole('dan', `r${LISTED}`)),
      revokeRoleMany: await refused(adapter.revokeRoleMany([{ roleId: `r${LISTED}`, subjectId: 'dan' }])),
    }).toEqual({
      deletePolicy: { name: 'id', reason: 'collides' },
      deleteRole: { name: 'id', reason: 'collides' },
      revokeRole: { name: 'roleId', reason: 'collides' },
      revokeRoleMany: { name: 'roleId', reason: 'collides' },
    })
    expect([grants(), (await adapter.listPolicies()).length, (await adapter.listRoles()).length]).toEqual([
      ['a1', 'a2', 'a3', 'a4'],
      2,
      4,
    ])
    // The half names the row bun:sqlite wrote, and the id as stored names the other.
    await adapter.revokeRole('dan', 'r\uD800')
    expect(grants()).toEqual(['a2', 'a3', 'a4'])
    await adapter.revokeRole('dan', `r${LISTED}`)
    expect(grants()).toEqual(['a2', 'a3'])
    await adapter.deletePolicy('p\uD800')
    expect((await adapter.listPolicies()).map((p) => p.id)).toEqual([`p${LISTED}`])
  })

  // SECURITY: a move reaches the rows a revoke reaches. By the ids as the store lists them it matched nothing, so it
  // reported no grant to move, and the engine's revoke-then-assign fallback is not taken for an adapter that moves.
  it('updateAssignmentScope by the ids as listed, or by the half of its scope, moves the grant bun:sqlite wrote', async () => {
    const { adapter, grants, raw } = store()
    raw.exec(
      `insert into iam_assignments (id, subject_id, role_id, scope) values ('a4', 'dan', 'editor', ${text('org')})`,
    )
    const scopes = () =>
      raw
        .prepare('select id, hex(scope) as scope from iam_assignments where scope is not null order by id')
        .all()
        .map((r) => [r.id, r.scope])
    expect({
      byHalf: await adapter.updateAssignmentScope('dan', 'editor', 'org\uD800', 'org-3'),
      byListedScope: await adapter.updateAssignmentScope('eve', 'editor', `org${LISTED}`, 'org-2'),
      byListedSubject: await adapter.updateAssignmentScope(`gil${LISTED}`, 'editor', undefined, 'org-1'),
    }).toEqual({ byHalf: true, byListedScope: true, byListedSubject: true })
    expect(grants()).toEqual(['a1', 'a2', 'a3', 'a4'])
    expect(scopes()).toEqual([
      ['a2', Buffer.from('org-1').toString('hex').toUpperCase()],
      ['a3', Buffer.from('org-2').toString('hex').toUpperCase()],
      ['a4', Buffer.from('org-3').toString('hex').toUpperCase()],
    ])
    expect(await adapter.getSubjectScopedRoles?.('eve')).toEqual([{ role: 'editor', scope: 'org-2' }])
  })

  it('updateAssignmentScope refuses a move whose scope names two stored forms, before any write', async () => {
    const { adapter, raw } = store()
    raw.exec(
      "insert into iam_assignments (id, subject_id, role_id, scope) values ('a4', 'eve', 'editor', 'org' || char(65533, 65533, 65533))",
    )
    const before = raw.prepare('select id, hex(scope) as scope from iam_assignments order by id').all()
    const err = await adapter.updateAssignmentScope('eve', 'editor', `org${LISTED}`, 'org-2').catch((e: unknown) => e)
    expect(hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') && err.meta).toEqual({
      name: 'fromScope',
      reason: 'collides',
    })
    expect(raw.prepare('select id, hex(scope) as scope from iam_assignments order by id').all()).toEqual(before)
    // Each form can be named on its own: the half names the row bun:sqlite wrote.
    expect(await adapter.updateAssignmentScope('eve', 'editor', 'org\uD800', 'org-2')).toBe(true)
    expect(await adapter.updateAssignmentScope('eve', 'editor', `org${LISTED}`, 'org-1')).toBe(true)
  })

  // SECURITY: each scope alone held one stored form, so the move took the grant at the target as this one, dropped the
  // source and reported a move. The grant left was another stored form's, which a check of the id may never read.
  it('updateAssignmentScope refuses a move whose two scopes hold two stored forms of the subject or the role', async () => {
    const { adapter, raw } = store()
    raw.exec(`
      insert into iam_roles (id, name, permissions) values ('r' || char(65533, 65533, 65533), 'Kept', '[]');
      insert into iam_assignments (id, subject_id, role_id, scope) values ('a5', 'gil' || char(65533, 65533, 65533), 'editor', 'org-1');
      insert into iam_assignments (id, subject_id, role_id, scope) values ('a6', 'dan', 'r' || char(65533, 65533, 65533), 'org-1');
    `)
    const rows = () =>
      raw.prepare('select id, hex(subject_id) as s, hex(role_id) as r, scope from iam_assignments order by id').all()
    const before = rows()
    const meta = (call: Promise<unknown>) =>
      call.then(
        (value) => ({ resolved: value }),
        (err: unknown) => (hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : { threw: String(err) }),
      )
    expect({
      role: await meta(adapter.updateAssignmentScope('dan', `r${LISTED}`, undefined, 'org-1')),
      subject: await meta(adapter.updateAssignmentScope(`gil${LISTED}`, 'editor', undefined, 'org-1')),
    }).toEqual({
      role: { name: 'roleId', reason: 'collides' },
      subject: { name: 'subjectId', reason: 'collides' },
    })
    expect(rows()).toEqual(before)
  })

  it('updateAssignmentScope onto a scope bun:sqlite wrote takes that grant as the one at the target', async () => {
    const { adapter, grants, raw } = store()
    raw.exec("insert into iam_assignments (id, subject_id, role_id, scope) values ('a4', 'eve', 'editor', 'org-1')")
    // The active grant at the target, kept as bun:sqlite wrote it, stays; the moved one goes, as for any target.
    expect(await adapter.updateAssignmentScope('eve', 'editor', 'org-1', `org${LISTED}`)).toBe(true)
    expect(grants()).toEqual(['a1', 'a2', 'a3'])
  })

  // SECURITY: a store that keeps the half as U+FFFD removes the grant of `gil\uFFFD` for a revoke by `gil\uD800`.
  // `RETURNING` hands back `gil\uFFFD`, which is not the id asked, so the row reported `changed: false` and the audit
  // log missed the revoke.
  it('revokeRoleMany by half a surrogate pair credits the row kept as U+FFFD that it removed', async () => {
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    raw.exec(`
      insert into iam_roles (id, name, permissions) values ('editor', 'Editor', '[]');
      insert into iam_assignments (id, subject_id, role_id) values ('a1', 'gil' || char(65533), 'editor');
    `)
    expect(await adapter.revokeRoleMany([{ roleId: 'editor', subjectId: 'gil\uD800' }])).toEqual([0])
    expect(raw.prepare('select count(*) as n from iam_assignments').get()?.n).toBe(0)
  })
})

describe('a grant whose start is still ahead, against a real SQLite engine', () => {
  const stored = (raw: DatabaseSync) =>
    raw.prepare('select subject_id, role_id, scope, starts_at, expires_at from iam_assignments order by rowid').all()
  const code = (call: Promise<unknown>) =>
    call.then(
      () => 'resolved',
      (err: unknown) => (err as IamError).code,
    )

  // SECURITY: a ban booked for a week from Monday is a grant that is not active yet. Taken for an elapsed one, it was
  // deleted and written again with whatever window the next call named, so a one-second ban lifted it.
  // Windows are made when the case runs: an end a second away, made when the file is read, has passed by then.
  it.each([
    ['another end', () => ({ expiresAt: new Date(Date.now() + 2 * HOUR), startsAt: new Date(Date.now() + HOUR) })],
    ['no window at all', () => ({})],
    ['a start now and an end a second away', () => ({ expiresAt: new Date(Date.now() + 1000) })],
  ])('assignRole refuses %s and keeps the booked grant', async (_label, window) => {
    const again = window()
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('banned', 'Banned'))
    const booked = { expiresAt: new Date(Date.now() + 9 * HOUR), startsAt: new Date(Date.now() + HOUR) }
    await adapter.assignRole('alice', 'banned', 'org-1', booked)
    const before = stored(raw)

    expect(await code(adapter.assignRole('alice', 'banned', 'org-1', again))).toBe('IAM_ASSIGN_GRANT_HELD')
    expect(
      await code(adapter.assignRoleMany([{ opts: again, roleId: 'banned', scope: 'org-1', subjectId: 'alice' }])),
    ).toBe('IAM_ASSIGN_GRANT_HELD')
    expect(stored(raw)).toEqual(before)
  })

  it('takes an exact repeat of the booked grant as done, and writes nothing', async () => {
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('banned', 'Banned'))
    const booked = { expiresAt: new Date(Date.now() + 9 * HOUR), startsAt: new Date(Date.now() + HOUR) }
    await adapter.assignRole('alice', 'banned', 'org-1', booked)
    const before = stored(raw)

    await adapter.assignRole('alice', 'banned', 'org-1', booked)
    const written = await adapter.assignRoleMany([
      { opts: booked, roleId: 'banned', scope: 'org-1', subjectId: 'alice' },
    ])

    expect({ rows: stored(raw), written }).toEqual({ rows: before, written: [] })
  })

  it('CONTROL: still writes a grant again once its end has passed', async () => {
    const { db, raw } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('banned', 'Banned'))
    raw.exec(
      `insert into iam_assignments (id, subject_id, role_id, scope, expires_at) values ('a1', 'alice', 'banned', 'org-1', ${Date.now() - 1000})`,
    )
    await adapter.assignRole('alice', 'banned', 'org-1')
    expect(stored(raw)).toEqual([
      { expires_at: null, role_id: 'banned', scope: 'org-1', starts_at: null, subject_id: 'alice' },
    ])
  })
})

describe('id columns that fold case, on the sqlite dialect, against a real SQLite engine', () => {
  const NOCASE_ROLE_IDS_DDL = DDL.replace(
    'create table iam_roles (\n  id text primary key not null,',
    'create table iam_roles (\n  id text primary key not null collate nocase,',
  ).replace('role_id text not null,', 'role_id text not null collate nocase,')
  const NOCASE_POLICY_IDS_DDL = DDL.replace(
    'create table iam_policies (\n  id text primary key not null,',
    'create table iam_policies (\n  id text primary key not null collate nocase,',
  )
  const meta = (call: Promise<unknown>) =>
    call.then(
      () => 'resolved',
      (err: unknown) => (hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : (err as IamError).code),
    )
  const rows = (raw: DatabaseSync, table: string) => raw.prepare(`select * from ${table} order by rowid`).all()
  const deny = (id: string): AccessControl.IPolicy<string, string, string> => ({
    algorithm: 'deny-overrides',
    id,
    name: id,
    rules: [{ actions: ['*'], conditions: { all: [] }, effect: 'deny', id: 'r1', priority: 0, resources: ['*'] }],
  })
  const allow = (id: string): AccessControl.IPolicy<string, string, string> => ({
    algorithm: 'deny-overrides',
    id,
    name: id,
    rules: [{ actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'r1', priority: 0, resources: ['*'] }],
  })
  const snapshot = (policies: unknown[], roles: unknown[]) => ({ policies, roles, schemaVersion: 1 }) as never

  it('each DDL differs from the shipped one', () => {
    expect([NOCASE_ROLE_IDS_DDL, NOCASE_POLICY_IDS_DDL].map((ddl) => ddl === DDL)).toEqual([false, false])
  })

  // SECURITY: the engine reads role ids exactly. A grant of SUSPENDED stored for the role kept as suspended was a grant
  // of a role the engine does not have, so the deny on suspended never reached its holder.
  it('refuses a grant of a role stored only under another case, and writes nothing', async () => {
    const { db, raw } = makeEngine([], undefined, { ddl: NOCASE_ROLE_IDS_DDL })
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('suspended', 'Suspended'))

    expect({
      batch: await meta(adapter.assignRoleMany([{ roleId: 'SUSPENDED', subjectId: 'alice' }])),
      one: await meta(adapter.assignRole('alice', 'SUSPENDED')),
      read: await adapter.getRole('SUSPENDED'),
    }).toEqual({ batch: 'IAM_ROLE_NOT_FOUND', one: 'IAM_ROLE_NOT_FOUND', read: null })
    expect(rows(raw, 'iam_assignments')).toEqual([])
  })

  it('refuses to save or delete a role under another case of a stored one, and keeps its inherits edges', async () => {
    const { db, raw } = makeEngine([], undefined, { ddl: NOCASE_ROLE_IDS_DDL })
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('billing', 'Billing'))
    await adapter.saveRole({ ...role('admin', 'Admin'), inherits: ['billing'] })
    const before = { grants: rows(raw, 'iam_assignments'), roles: rows(raw, 'iam_roles') }

    expect({
      deleted: await meta(adapter.deleteRole('BILLING')),
      saved: await meta(adapter.saveRole(role('BILLING', 'Billing'))),
    }).toEqual({
      deleted: { name: 'id', reason: 'collides' },
      saved: { name: 'id', reason: 'collides' },
    })
    expect({ grants: rows(raw, 'iam_assignments'), roles: rows(raw, 'iam_roles') }).toEqual(before)
  })

  // SECURITY: a replace import deleted the deny kept as p1 to save one as P1, and a merge of P1 and p1 kept whichever
  // came last, the allow over the deny.
  it.each(['merge', 'replace'] as const)(
    'in %s mode, refuses two policy ids the column takes for one, or one and a stored id, before any write',
    async (mode) => {
      const { db, raw } = makeEngine([], undefined, { ddl: NOCASE_POLICY_IDS_DDL })
      const adapter = adapterFor('sqlite', db)
      await adapter.savePolicy(deny('p1'))
      const engine = new IamEngine({ adapter })
      const before = rows(raw, 'iam_policies')

      expect({
        inSnapshot: await meta(engine.admin.import(snapshot([deny('p2'), allow('P2')], []), { mode })),
        stored: await meta(engine.admin.import(snapshot([allow('P1')], []), { mode })),
      }).toEqual({
        inSnapshot: { name: 'policies[1].id', reason: 'collides', with: 'policies[0].id' },
        stored: { name: 'policies[0].id', reason: 'collides', with: 'stored' },
      })
      expect(rows(raw, 'iam_policies')).toEqual(before)
    },
  )

  it('refuses to save or delete a policy under another case of a stored one', async () => {
    const { db, raw } = makeEngine([], undefined, { ddl: NOCASE_POLICY_IDS_DDL })
    const adapter = adapterFor('sqlite', db)
    await adapter.savePolicy(deny('p1'))
    const before = rows(raw, 'iam_policies')

    expect({
      deleted: await meta(adapter.deletePolicy('P1')),
      read: await adapter.getPolicy('P1'),
      saved: await meta(adapter.savePolicy(allow('P1'))),
    }).toEqual({ deleted: { name: 'id', reason: 'collides' }, read: null, saved: { name: 'id', reason: 'collides' } })
    expect(rows(raw, 'iam_policies')).toEqual(before)
  })

  // SECURITY: the engine matches a grant's scope to the request's exactly. A ban at ORG-1 the insert skipped for the
  // grant kept at org-1 was reported done, and the check at ORG-1 never saw it.
  it('refuses a grant at another case of a scope the subject already holds the role at, and writes nothing', async () => {
    const { db, raw } = makeEngine([], undefined, { ddl: NOCASE_SCOPE_DDL })
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('banned', 'Banned'))
    await adapter.assignRole('alice', 'banned', 'org-1')
    const before = rows(raw, 'iam_assignments')

    expect({
      batch: await meta(adapter.assignRoleMany([{ roleId: 'banned', scope: 'ORG-1', subjectId: 'alice' }])),
      one: await meta(adapter.assignRole('alice', 'banned', 'ORG-1')),
    }).toEqual({
      batch: { name: 'scope', reason: 'collides' },
      one: { name: 'scope', reason: 'collides' },
    })
    expect(rows(raw, 'iam_assignments')).toEqual(before)
  })

  // A column that folds the subject takes ALICE for alice on every read and write, so the two rows are one grant.
  it('refuses a batch whose two spellings of one subject ask for different windows, before any write', async () => {
    const { db, raw } = makeEngine([], undefined, { ddl: NOCASE_SUBJECTS_DDL })
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    await adapter.saveRole(role('viewer', 'Viewer'))

    const err = await adapter
      .assignRoleMany([
        { roleId: 'viewer', subjectId: 'bob' },
        { opts: { expiresAt: new Date(Date.now() + HOUR) }, roleId: 'editor', subjectId: 'alice' },
        { roleId: 'editor', subjectId: 'ALICE' },
      ])
      .catch((e: unknown) => e)

    expect({
      code: (err as IamError).code,
      meta: metaOf(err as IamError<'IAM_ASSIGN_GRANT_HELD'>, 'IAM_ASSIGN_GRANT_HELD'),
    }).toEqual({ code: 'IAM_ASSIGN_GRANT_HELD', meta: { adapter: 'drizzle', fields: ['expiresAt'], index: 2 } })
    expect(rows(raw, 'iam_assignments')).toEqual([])
  })

  it('takes two spellings of one subject with the same terms as one grant, and credits the first', async () => {
    const { db, raw } = makeEngine([], undefined, { ddl: NOCASE_SUBJECTS_DDL })
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))

    const written = await adapter.assignRoleMany([
      { roleId: 'editor', subjectId: 'alice' },
      { roleId: 'editor', subjectId: 'ALICE' },
    ])

    expect({ count: rows(raw, 'iam_assignments').length, written }).toEqual({ count: 1, written: [0] })
  })

  // SECURITY: an audit log that follows `changed` recorded nothing for a revoke the column matched in another case.
  it('credits a revoke by another case of the subject with the grant it removed', async () => {
    const { db } = makeEngine([], undefined, { ddl: NOCASE_SUBJECTS_DDL })
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    await adapter.assignRole('alice', 'editor', 'org-1')

    expect(await adapter.revokeRoleMany([{ roleId: 'editor', scope: 'org-1', subjectId: 'ALICE' }])).toEqual([0])
  })
})

describe('a batch grant whose role is deleted while it writes, on SQLite without foreign keys', () => {
  it('rejects with IAM_ROLE_NOT_FOUND and keeps no row of the batch, of the other roles either', async () => {
    let armed = false
    const { db, raw } = makeEngine(
      [],
      {
        after: (sql) => {
          if (!armed || !/^insert into "iam_assignments"/i.test(sql)) return
          armed = false
          raw.exec(`delete from iam_roles where id = 'viewer'`)
        },
      },
      { foreignKeys: false },
    )
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    await adapter.saveRole(role('viewer', 'Viewer'))
    await adapter.assignRole('carol', 'editor')
    armed = true

    const err = await adapter
      .assignRoleMany([
        { roleId: 'editor', subjectId: 'alice' },
        { roleId: 'viewer', subjectId: 'alice' },
        { roleId: 'editor', subjectId: 'bob' },
      ])
      .catch((e: unknown) => e)

    expect((err as IamError).code).toBe('IAM_ROLE_NOT_FOUND')
    expect(raw.prepare('select subject_id, role_id from iam_assignments order by rowid').all()).toEqual([
      { role_id: 'editor', subject_id: 'carol' },
    ])
  })
})

describe('a batch larger than the bound parameters one SQLite statement takes, against a real SQLite engine', () => {
  // node:sqlite takes 250,000 bound parameters; better-sqlite3 and bun:sqlite take SQLite's default, 32,766.
  const DEFAULT_LIMIT: IGates = {
    before: (_sql, params) => {
      if (params.length > 32_766) throw new Error('too many SQL variables')
    },
  }

  it('grants and revokes every row, and credits each', async () => {
    const { db, raw } = makeEngine([], DEFAULT_LIMIT)
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    const many = Array.from({ length: 5000 }, (_, i) => ({ roleId: 'editor', subjectId: `user-${i}` }))

    const granted = await adapter.assignRoleMany(many)
    const count = () => raw.prepare('select count(*) as n from iam_assignments').get()?.n
    const afterGrant = count()
    const revoked = await adapter.revokeRoleMany([...many, ...many, ...many])

    expect({ afterGrant, granted: granted?.length, left: count(), revoked: revoked?.length }).toEqual({
      afterGrant: 5000,
      granted: 5000,
      left: 0,
      revoked: 5000,
    })
  }, 30_000)
})

describe('a batch revoke that holds a row with no scope and a narrower one, against a real SQLite engine', () => {
  it('credits the row with no scope, which covers the narrower one, whichever comes first', async () => {
    const { db } = makeEngine([])
    const adapter = adapterFor('sqlite', db)
    await adapter.saveRole(role('editor', 'Editor'))
    await adapter.assignRole('alice', 'editor', 'org-1')

    expect(
      await adapter.revokeRoleMany([
        { roleId: 'editor', scope: 'org-1', subjectId: 'alice' },
        { roleId: 'editor', subjectId: 'alice' },
      ]),
    ).toEqual([1])
  })
})
