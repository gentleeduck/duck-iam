// `starts_at`/`expires_at` bound when an assignment is active; `attributes` carries per-grant data onto `IScopedRole`.
// All three are opt-in: a row with them NULL is an unbounded grant with no attributes.
import { and, eq } from 'drizzle-orm'
import { drizzle } from 'drizzle-orm/pg-proxy'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { hasIamErrorCode, IamError, metaOf } from '../../../core/errors'
import { type IamDrizzle, IamDrizzleAdapter } from '../index'
import { iamAssignments, iamPolicies, iamRoles, iamSubjectAttrs } from '../pg'
import { fakeSql } from './fake-sql'

type A = 'read'
type R = 'post'
type Ro = 'editor' | 'viewer'
type S = 'org-1' | 'org-2'

interface Row {
  [key: string]: unknown
}

type Condition = { kind: 'eq'; col: string; val: unknown } | { kind: 'and'; conds: Condition[] }

function rowMatches(row: Row, cond: Condition | undefined): boolean {
  if (!cond) return true
  if (cond.kind === 'and') return cond.conds.every((c) => rowMatches(row, c))
  return row[cond.col] === cond.val
}

function makeMock(json: 'native' | 'string' = 'native') {
  const assignments: Row[] = []
  const col = (name: string) => ({ __col: name })
  const colName = (c: unknown): string => (c as { __col: string }).__col

  const tableRefs = {
    assignments: {
      attributes: col('attributes'),
      expiresAt: col('expiresAt'),
      id: col('id'),
      roleId: col('roleId'),
      scope: col('scope'),
      startsAt: col('startsAt'),
      subjectId: col('subjectId'),
    },
    roles: { id: col('id') },
  } as unknown as IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'pg'>['tables']

  const buildSelect = () => {
    let where: Condition | undefined
    const run = () => assignments.filter((r) => rowMatches(r, where))
    const chain = {
      where(c: Condition) {
        where = c
        return chain
      },
      then(onFulfilled: (v: Row[]) => unknown) {
        return Promise.resolve(run()).then(onFulfilled)
      },
    }
    return chain
  }

  const onPolicyError = vi.fn<(err: Error, ctx: { adapter: 'drizzle'; rowId: string }) => void>()

  const config: IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'pg'> = {
    db: {
      // Every role is stored, under the id asked for, since `assignRole` refuses a grant of one that is not.
      select: () => ({
        from: (table: unknown) =>
          table === tableRefs.roles
            ? {
                where: (c: { val?: unknown }) => {
                  const roles = Promise.resolve([{ id: c.val }])
                  return { limit: () => roles, then: (ok: (v: unknown) => unknown) => roles.then(ok) }
                },
              }
            : buildSelect(),
      }),
      insert: () => ({
        values: (data: Record<string, unknown> | Record<string, unknown>[]) => ({
          onConflictDoNothing: () => {
            const written: Row[] = []
            for (const row of Array.isArray(data) ? data : [data]) {
              const held = assignments.some(
                (r) => r.subjectId === row.subjectId && r.roleId === row.roleId && (r.scope ?? null) === row.scope,
              )
              if (held) continue
              const stored = { id: `a${assignments.length + 1}`, ...row }
              assignments.push(stored)
              written.push(stored)
            }
            return { returning: () => Promise.resolve(written), then: (ok: (v: unknown) => unknown) => ok(undefined) }
          },
        }),
      }),
      update: () => ({ set: () => ({ where: () => Promise.resolve() }) }),
      delete: () => ({ where: () => Promise.resolve() }),
    } as unknown as IamDrizzle.AnyDrizzleDb,
    tables: tableRefs,
    ops: {
      eq: (c: unknown, val: unknown) => fakeSql({ kind: 'eq', col: colName(c), val } satisfies Condition),
      and: (...conds) =>
        ({ kind: 'and', conds: conds.filter(Boolean) }) as unknown as ReturnType<
          IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'pg'>['ops']['and']
        >,
    },
    json,
    onPolicyError,
  }

  return { config, assignments, onPolicyError }
}

const HOUR = 60 * 60 * 1000

describe('IamDrizzleAdapter assignment expiry', () => {
  let mock: ReturnType<typeof makeMock>

  beforeEach(() => {
    mock = makeMock()
  })

  it('getSubjectRoles excludes an expired unscoped assignment', async () => {
    mock.assignments.push({
      id: 'a1',
      subjectId: 'sub-1',
      roleId: 'editor',
      scope: null,
      expiresAt: new Date(Date.now() - HOUR),
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectRoles('sub-1')).toEqual([])
  })

  it('getSubjectRoles excludes an assignment that has not started yet', async () => {
    mock.assignments.push({
      id: 'a1',
      subjectId: 'sub-1',
      roleId: 'editor',
      scope: null,
      startsAt: new Date(Date.now() + HOUR),
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectRoles('sub-1')).toEqual([])
  })

  it('getSubjectRoles includes an assignment inside its active window', async () => {
    mock.assignments.push({
      id: 'a1',
      subjectId: 'sub-1',
      roleId: 'editor',
      scope: null,
      startsAt: new Date(Date.now() - HOUR),
      expiresAt: new Date(Date.now() + HOUR),
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectRoles('sub-1')).toEqual(['editor'])
  })

  it('getSubjectRoles includes a row with no bounds at all, unchanged from before this column existed', async () => {
    mock.assignments.push({ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: null })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectRoles('sub-1')).toEqual(['editor'])
  })

  it('getSubjectScopedRoles excludes an expired scoped assignment', async () => {
    mock.assignments.push({
      id: 'a1',
      subjectId: 'sub-1',
      roleId: 'editor',
      scope: 'org-1',
      expiresAt: new Date(Date.now() - HOUR),
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectScopedRoles('sub-1')).toEqual([])
  })

  it('only expiresAt set (no startsAt) is active until it expires', async () => {
    mock.assignments.push({
      id: 'a1',
      subjectId: 'sub-1',
      roleId: 'editor',
      scope: null,
      expiresAt: new Date(Date.now() + HOUR),
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectRoles('sub-1')).toEqual(['editor'])
  })

  it('only startsAt set (no expiresAt) is active forever once started', async () => {
    mock.assignments.push({
      id: 'a1',
      subjectId: 'sub-1',
      roleId: 'editor',
      scope: null,
      startsAt: new Date(Date.now() - HOUR),
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectRoles('sub-1')).toEqual(['editor'])
  })

  it('dedupes an unscoped role even when one of two grants is expired', async () => {
    mock.assignments.push(
      { id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: null, expiresAt: new Date(Date.now() - HOUR) },
      { id: 'a2', subjectId: 'sub-1', roleId: 'editor', scope: null },
    )
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectRoles('sub-1')).toEqual(['editor'])
  })

  it('an expired scoped assignment is fully excluded, attributes included', async () => {
    mock.assignments.push({
      id: 'a1',
      subjectId: 'sub-1',
      roleId: 'editor',
      scope: 'org-1',
      expiresAt: new Date(Date.now() - HOUR),
      attributes: { department: 'sales' },
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectScopedRoles('sub-1')).toEqual([])
  })

  it('assignRole writes startsAt/expiresAt through to the row', async () => {
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const startsAt = new Date(Date.now() - HOUR)
    const expiresAt = new Date(Date.now() + HOUR)
    await adapter.assignRole('sub-1', 'editor', undefined, { startsAt, expiresAt })
    expect(mock.assignments[0]).toMatchObject({ startsAt, expiresAt })
  })

  it('assignRole without opts writes null, not undefined, for all three columns', async () => {
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await adapter.assignRole('sub-1', 'editor')
    expect(mock.assignments[0]).toMatchObject({ startsAt: null, expiresAt: null, attributes: null })
  })
})

describe('IamDrizzleAdapter refuses grant options it cannot keep, before any write', () => {
  const refusal = (call: Promise<unknown>) =>
    call.then(
      () => 'resolved',
      (err: unknown) => {
        const e = err as IamError
        return { code: e.code, meta: e.meta }
      },
    )

  // SECURITY: a table made before 5.6.0 has no window or bag columns. drizzle leaves out a value for a column the
  // table lacks, so "admin for one hour" was stored as admin for good.
  it.each([
    ['an end', { expiresAt: new Date(Date.now() + HOUR) }, ['expiresAt']],
    ['a start', { startsAt: new Date(Date.now() + HOUR) }, ['startsAt']],
    ['a bag', { attributes: { risk: 1 } }, ['attributes']],
  ])('refuses %s on a table without that column', async (_label, opts, fields) => {
    const mock = makeMock()
    const t = mock.config.tables.assignments as unknown as Record<string, unknown>
    delete t.startsAt
    delete t.expiresAt
    delete t.attributes
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const expected = { code: 'IAM_ASSIGN_OPTIONS_UNSUPPORTED', meta: { adapter: 'drizzle', fields } }
    expect(await refusal(adapter.assignRole('sub-1', 'editor', 'org-1', opts))).toEqual(expected)
    expect(
      await refusal(adapter.assignRoleMany([{ opts, roleId: 'editor', scope: 'org-1', subjectId: 'sub-1' }])),
    ).toEqual(expected)
    expect(mock.assignments).toEqual([])
    // Without options the grant still works on such a table.
    await adapter.assignRole('sub-1', 'editor')
    expect(mock.assignments).toHaveLength(1)
  })

  // A grant's bag reaches conditions through scopedRoles only, so on a grant with no scope no read ever returned it.
  it('refuses a bag on a grant with no scope', async () => {
    const mock = makeMock()
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const opts = { attributes: { department: 'sales' } }
    const expected = { code: 'IAM_ASSIGN_OPTIONS_UNSUPPORTED', meta: { adapter: 'drizzle', fields: ['attributes'] } }
    expect(await refusal(adapter.assignRole('sub-1', 'editor', undefined, opts))).toEqual(expected)
    expect(await refusal(adapter.assignRoleMany([{ opts, roleId: 'editor', subjectId: 'sub-1' }]))).toEqual(expected)
    expect(mock.assignments).toEqual([])
  })

  // Postgres refused a bound past 9999 with "time zone displacement out of range", MySQL with "Incorrect datetime
  // value", and under a permissive sql_mode MySQL stored a zero date.
  it.each([
    ['an end past year 9999', { expiresAt: new Date('+010000-01-01T00:00:00.000Z') }, 'expiresAt'],
    ['a start before year 1', { startsAt: new Date('-000001-12-31T00:00:00.000Z') }, 'startsAt'],
  ])('refuses %s with the field named', async (_label, opts, field) => {
    const mock = makeMock()
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await refusal(adapter.assignRole('sub-1', 'editor', 'org-1', opts))).toEqual({
      code: 'IAM_ASSIGN_WINDOW_INVALID_DATE',
      meta: { adapter: 'drizzle', field },
    })
    expect(mock.assignments).toEqual([])
  })

  it('CONTROL: takes the last millisecond of year 9999', async () => {
    const mock = makeMock()
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await adapter.assignRole('sub-1', 'editor', 'org-1', { expiresAt: new Date('9999-12-31T23:59:59.999Z') })
    expect(mock.assignments).toHaveLength(1)
  })

  // A column of your own that keeps whole seconds moves a bound to its second, and a SQLite ban lifted up to 999 ms early.
  it('refuses a bound a column that keeps whole seconds would move, and takes a whole second', async () => {
    const mock = makeMock()
    const t = mock.config.tables.assignments as unknown as Record<string, unknown>
    t.expiresAt = { __col: 'expiresAt', mode: 'timestamp' }
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const whole = Math.floor(Date.now() / 1000) * 1000 + HOUR
    expect(await refusal(adapter.assignRole('sub-1', 'editor', 'org-1', { expiresAt: new Date(whole + 1) }))).toEqual({
      code: 'IAM_ASSIGN_WINDOW_INVALID_DATE',
      meta: { adapter: 'drizzle', field: 'expiresAt', unitMs: 1000 },
    })
    expect(mock.assignments).toEqual([])
    await adapter.assignRole('sub-1', 'editor', 'org-1', { expiresAt: new Date(whole) })
    expect(mock.assignments).toHaveLength(1)
  })

  // The refusal names the step the column keeps, so the caller can round the bound to it rather than guess.
  it.each([
    ['an integer column in timestamp mode', { mode: 'timestamp' }, 1000, 999],
    ['a datetime(0) column', { getSQLType: () => 'datetime(0)' }, 1000, 1],
    ['a datetime(1) column', { getSQLType: () => 'datetime(1)' }, 100, 50],
    ['a timestamp(2) column', { getSQLType: () => 'timestamp(2)' }, 10, 5],
  ])('names the step %s keeps a startsAt to, in unitMs', async (_name, column, unitMs, off) => {
    const mock = makeMock()
    const t = mock.config.tables.assignments as unknown as Record<string, unknown>
    t.startsAt = { __col: 'startsAt', ...column }
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const whole = Math.floor(Date.now() / 1000) * 1000 + HOUR
    expect(await refusal(adapter.assignRole('sub-1', 'editor', 'org-1', { startsAt: new Date(whole + off) }))).toEqual({
      code: 'IAM_ASSIGN_WINDOW_INVALID_DATE',
      meta: { adapter: 'drizzle', field: 'startsAt', unitMs },
    })
    expect(mock.assignments).toEqual([])
  })

  // A JSON body or plain JS caller can send `attributes: null`. It wrote the grant, then threw, and every retry threw.
  it('takes attributes: null as no bag, and a repeat as done', async () => {
    const mock = makeMock()
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const opts = { attributes: null } as never
    await adapter.assignRole('sub-1', 'editor', 'org-1', opts)
    await adapter.assignRole('sub-1', 'editor', 'org-1', opts)
    expect(await adapter.assignRoleMany([{ opts, roleId: 'editor', scope: 'org-1', subjectId: 'sub-1' }])).toEqual([])
    expect(mock.assignments).toMatchObject([{ attributes: null, roleId: 'editor', scope: 'org-1' }])
  })
})

// A grant whose end had passed was stored and reported assigned, and granted nothing, so a ban given with a past
// expiresAt silently did nothing.
describe('IamDrizzleAdapter refuses a grant whose end has passed', () => {
  const refusal = (call: Promise<unknown>) =>
    call.then(
      () => 'resolved',
      (err: unknown) => {
        const e = err as IamError
        return { code: e.code, meta: e.meta }
      },
    )
  const expected = { code: 'IAM_ASSIGN_OPTIONS_UNSUPPORTED', meta: { adapter: 'drizzle', fields: ['expiresAt'] } }

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2027-03-01T00:00:00.000Z'))
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it.each([
    ['an end an hour ago', { expiresAt: new Date('2027-02-28T23:00:00.000Z') }],
    ['an end at this very moment', { expiresAt: new Date('2027-03-01T00:00:00.000Z') }],
    [
      'a window that ended',
      { expiresAt: new Date('2027-02-01T00:00:00.000Z'), startsAt: new Date('2027-01-01T00:00:00.000Z') },
    ],
  ])('refuses %s, and writes nothing', async (_label, opts) => {
    const mock = makeMock()
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await refusal(adapter.assignRole('sub-1', 'editor', 'org-1', opts))).toEqual(expected)
    expect(
      await refusal(
        adapter.assignRoleMany([
          { roleId: 'viewer', subjectId: 'sub-2' },
          { opts, roleId: 'editor', scope: 'org-1', subjectId: 'sub-1' },
        ]),
      ),
    ).toEqual(expected)
    expect(mock.assignments).toEqual([])
  })

  it('CONTROL: takes an end one millisecond ahead, and a start already past', async () => {
    const mock = makeMock()
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await adapter.assignRole('sub-1', 'editor', 'org-1', {
      expiresAt: new Date('2027-03-01T00:00:00.001Z'),
      startsAt: new Date('2027-02-01T00:00:00.000Z'),
    })
    expect(mock.assignments).toHaveLength(1)
  })
})

describe('IamDrizzleAdapter assignment expiry, exact boundary (fake clock)', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-01-01T00:00:00.000Z'))
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('is active at the exact instant startsAt is reached (inclusive lower bound)', async () => {
    const mock = makeMock()
    mock.assignments.push({
      id: 'a1',
      subjectId: 'sub-1',
      roleId: 'editor',
      scope: null,
      startsAt: new Date('2026-01-01T00:00:00.000Z'),
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectRoles('sub-1')).toEqual(['editor'])
  })

  it('is inactive at the exact instant expiresAt is reached (exclusive upper bound)', async () => {
    const mock = makeMock()
    mock.assignments.push({
      id: 'a1',
      subjectId: 'sub-1',
      roleId: 'editor',
      scope: null,
      expiresAt: new Date('2026-01-01T00:00:00.000Z'),
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectRoles('sub-1')).toEqual([])
  })

  it('is active one millisecond before expiresAt', async () => {
    const mock = makeMock()
    mock.assignments.push({
      id: 'a1',
      subjectId: 'sub-1',
      roleId: 'editor',
      scope: null,
      expiresAt: new Date('2026-01-01T00:00:00.001Z'),
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectRoles('sub-1')).toEqual(['editor'])
  })
})

describe('IamDrizzleAdapter assignment attributes', () => {
  let mock: ReturnType<typeof makeMock>

  beforeEach(() => {
    mock = makeMock()
  })

  it('surfaces attributes onto the scoped role', async () => {
    mock.assignments.push({
      id: 'a1',
      subjectId: 'sub-1',
      roleId: 'editor',
      scope: 'org-1',
      attributes: { department: 'sales' },
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectScopedRoles('sub-1')).toEqual([
      { role: 'editor', scope: 'org-1', attributes: { department: 'sales' } },
    ])
  })

  it('omits the attributes key rather than sending null when the column is empty', async () => {
    mock.assignments.push({ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1', attributes: null })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const [scoped] = await adapter.getSubjectScopedRoles('sub-1')
    expect(scoped).toEqual({ role: 'editor', scope: 'org-1' })
    expect(scoped && 'attributes' in scoped).toBe(false)
  })

  it('parses attributes stored as a JSON string (sqlite/text-column mode)', async () => {
    mock = makeMock('string')
    mock.assignments.push({
      id: 'a1',
      subjectId: 'sub-1',
      roleId: 'editor',
      scope: 'org-1',
      attributes: JSON.stringify({ department: 'sales' }),
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectScopedRoles('sub-1')).toEqual([
      { role: 'editor', scope: 'org-1', attributes: { department: 'sales' } },
    ])
  })

  // SECURITY: the grant was kept without its bag, so a deny reading `suspended` from it missed while the role still
  // granted. The read now refuses, as one of the subject's own bag does, and the engine denies the subject.
  it('refuses the read of a grant whose bag is no object, and reports it', async () => {
    mock.assignments.push({ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1', attributes: [1, 2, 3] })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await expect(adapter.getSubjectScopedRoles('sub-1')).rejects.toMatchObject({
      code: 'IAM_ATTRIBUTES_CORRUPT',
      meta: { adapter: 'drizzle', reason: 'not-object', subjectId: 'sub-1' },
    })
    expect(mock.onPolicyError).toHaveBeenCalled()
  })

  it('assignRole writes attributes under the configured json mode', async () => {
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await adapter.assignRole('sub-1', 'editor', 'org-1', { attributes: { department: 'sales' } })
    expect(mock.assignments[0]?.attributes).toEqual({ department: 'sales' })
  })

  // SECURITY: written as JSON, `risk: Infinity` reads back as `null`, and a nested value makes the read drop the whole
  // bag, so a deny on `subject.scopedRoles.0.attributes.risk gte 80` stopped applying to an app calling the adapter.
  it.each<[string, unknown, string]>([
    ['Infinity', { risk: Infinity }, 'not-finite'],
    ['a nested value', { risk: 99, teams: [{ id: 't1' }] }, 'not-storable'],
  ])(
    'assignRole and assignRoleMany refuse attributes holding %s, before anything is written',
    async (_what, attributes, reason) => {
      const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
      const opts = { attributes } as never
      const refused = (write: Promise<unknown>) =>
        write.then(
          () => null,
          (err: unknown) => metaOf(err as IamError<'IAM_ATTRIBUTES_INVALID'>, 'IAM_ATTRIBUTES_INVALID'),
        )
      expect(await refused(adapter.assignRole('sub-1', 'editor', 'org-1', opts))).toMatchObject({ reason })
      expect(
        await refused(
          adapter.assignRoleMany([
            { roleId: 'viewer', subjectId: 'sub-2' },
            { opts, roleId: 'editor', scope: 'org-1', subjectId: 'sub-1' },
          ]),
        ),
      ).toMatchObject({ reason })
      expect(mock.assignments).toEqual([])
    },
  )

  it('surfaces an empty object rather than treating it as absent', async () => {
    mock.assignments.push({ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1', attributes: {} })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const [scoped] = await adapter.getSubjectScopedRoles('sub-1')
    expect(scoped).toEqual({ role: 'editor', scope: 'org-1', attributes: {} })
  })

  it('passes a nested object through unchanged', async () => {
    const nested = { department: 'sales', region: { code: 'ES', tier: 2 } }
    mock.assignments.push({ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1', attributes: nested })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const [scoped] = await adapter.getSubjectScopedRoles('sub-1')
    expect(scoped?.attributes).toEqual(nested)
  })

  it.each<[string, 'native' | 'string', unknown, 'parse-failed' | 'not-object']>([
    ['an invalid JSON string', 'string', '{not valid json', 'parse-failed'],
    ['a JSON string that parses to null, rather than treating it as {}', 'string', 'null', 'not-object'],
    ['a native number', 'native', 42, 'not-object'],
    ['a native boolean', 'native', true, 'not-object'],
  ])('refuses the read of a grant whose bag is %s, and reports it', async (_what, mode, attributes, reason) => {
    mock = makeMock(mode)
    mock.assignments.push({ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1', attributes })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await expect(adapter.getSubjectScopedRoles('sub-1')).rejects.toMatchObject({
      code: 'IAM_ATTRIBUTES_CORRUPT',
      meta: { adapter: 'drizzle', reason, subjectId: 'sub-1' },
    })
    expect(mock.onPolicyError).toHaveBeenCalled()
  })

  it("refuses the whole read when one grant's bag is unreadable, a clean grant of the subject included", async () => {
    mock.assignments.push(
      { id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1', attributes: [1, 2, 3] },
      { id: 'a2', subjectId: 'sub-1', roleId: 'viewer', scope: 'org-2', attributes: { department: 'sales' } },
    )
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await expect(adapter.getSubjectScopedRoles('sub-1')).rejects.toMatchObject({ code: 'IAM_ATTRIBUTES_CORRUPT' })
  })

  it('CONTROL: reads the grants of another subject, and an unreadable bag on a grant no longer held', async () => {
    mock.assignments.push(
      { id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1', attributes: [1, 2, 3] },
      { id: 'a2', subjectId: 'sub-2', roleId: 'viewer', scope: 'org-2', attributes: { department: 'sales' } },
      { expiresAt: new Date(1000), id: 'a3', subjectId: 'sub-2', roleId: 'editor', scope: 'org-1', attributes: 7 },
    )
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectScopedRoles('sub-2')).toEqual([
      { role: 'viewer', scope: 'org-2', attributes: { department: 'sales' } },
    ])
  })

  it('falls back to subjectId in the error report when mysql leaves id null', async () => {
    mock.assignments.push({ id: null, subjectId: 'sub-1', roleId: 'editor', scope: 'org-1', attributes: [1, 2] })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await expect(adapter.getSubjectScopedRoles('sub-1')).rejects.toMatchObject({ code: 'IAM_ATTRIBUTES_CORRUPT' })
    const [, ctx] = mock.onPolicyError.mock.calls[0] ?? []
    expect(ctx?.rowId).toBe('sub-1')
  })
})

describe('an unreadable time bound fails closed', () => {
  // A ban is a grant too: read as an inactive row, a bound nobody can read lifted the ban for good.
  it.each([
    ['garbage string', 'not-a-date'],
    ['empty-ish string', '   '],
    ['invalid Date object', new Date('nope')],
    ['a hand-written forever on SQLite', 'infinity'],
    ['INT64 max, as a hand-written forever on SQLite', 9_223_372_036_854_775_807],
  ])('refuses the read of an assignment with an unparseable expiresAt (%s)', async (_label, expiresAt) => {
    const mock = makeMock()
    mock.assignments.push({ id: 'a1', subjectId: 'sub-1', roleId: 'suspended', scope: null, expiresAt })
    mock.assignments.push({ id: 'a2', subjectId: 'sub-2', roleId: 'suspended', scope: 'org-1', expiresAt })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await expect(adapter.getSubjectRoles('sub-1')).rejects.toThrow('IAM_DRIZZLE_TIMESTAMP_UNREADABLE')
    await expect(adapter.getSubjectScopedRoles('sub-2')).rejects.toThrow('IAM_DRIZZLE_TIMESTAMP_UNREADABLE')
    await expect(adapter.getSubjectGrantBoundary('sub-2')).rejects.toThrow('IAM_DRIZZLE_TIMESTAMP_UNREADABLE')
  })

  it('refuses the read of an assignment with an unparseable startsAt', async () => {
    const mock = makeMock()
    mock.assignments.push({ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: null, startsAt: 'whenever' })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await expect(adapter.getSubjectRoles('sub-1')).rejects.toThrow('IAM_DRIZZLE_TIMESTAMP_UNREADABLE')
  })

  it('refuses a grant over a held one whose bound cannot be read, and writes nothing', async () => {
    const mock = makeMock()
    mock.assignments.push({ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: null, expiresAt: 'whenever' })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await expect(adapter.assignRole('sub-1', 'editor')).rejects.toThrow('IAM_DRIZZLE_TIMESTAMP_UNREADABLE')
    expect(mock.assignments).toHaveLength(1)
  })

  it('a readable window still grants', async () => {
    const mock = makeMock()
    mock.assignments.push({
      expiresAt: new Date(Date.now() + HOUR),
      id: 'a1',
      roleId: 'editor',
      scope: null,
      startsAt: new Date(Date.now() - HOUR),
      subjectId: 'sub-1',
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectRoles('sub-1')).toEqual(['editor'])
  })
})

// The engine caches reads for `cacheTTL`, so this must report exactly the next future instant a window opens or closes.
describe('IamDrizzleAdapter.getSubjectGrantBoundary', () => {
  const NOW = Date.UTC(2026, 5, 1, 9, 0, 0)

  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(NOW)
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  function seed(rows: Array<Record<string, unknown>>) {
    const mock = makeMock()
    rows.forEach((r, i) => mock.assignments.push({ id: `a${i + 1}`, scope: null, subjectId: 'sub-1', ...r }))
    return { adapter: new IamDrizzleAdapter<A, R, Ro, S>(mock.config), mock }
  }

  it('is null when the subject holds nothing', async () => {
    const { adapter } = seed([])
    expect(await adapter.getSubjectGrantBoundary('sub-1')).toBeNull()
  })

  it('is null when every grant is unbounded', async () => {
    const { adapter } = seed([{ roleId: 'editor' }, { roleId: 'viewer', scope: 'org-1' }])
    expect(await adapter.getSubjectGrantBoundary('sub-1')).toBeNull()
  })

  it('reports the expiry of the one grant that has one', async () => {
    const { adapter } = seed([{ expiresAt: new Date(NOW + HOUR), roleId: 'editor' }])
    expect(await adapter.getSubjectGrantBoundary('sub-1')).toBe(NOW + HOUR)
  })

  it('reports a future start, so a scheduled grant is not cached as absent past it', async () => {
    const { adapter } = seed([{ roleId: 'editor', startsAt: new Date(NOW + 5 * HOUR) }])
    expect(await adapter.getSubjectGrantBoundary('sub-1')).toBe(NOW + 5 * HOUR)
  })

  it('takes the earliest of several bounds across several grants', async () => {
    const { adapter } = seed([
      { expiresAt: new Date(NOW + 8 * HOUR), roleId: 'editor' },
      { roleId: 'viewer', scope: 'org-1', startsAt: new Date(NOW + 2 * HOUR) },
      { expiresAt: new Date(NOW + 30 * HOUR), roleId: 'viewer', scope: 'org-2' },
    ])
    expect(await adapter.getSubjectGrantBoundary('sub-1')).toBe(NOW + 2 * HOUR)
  })

  it('takes the earliest of the two bounds on a single grant', async () => {
    const { adapter } = seed([
      { expiresAt: new Date(NOW + 3 * HOUR), roleId: 'editor', startsAt: new Date(NOW + HOUR) },
    ])
    expect(await adapter.getSubjectGrantBoundary('sub-1')).toBe(NOW + HOUR)
  })

  it('ignores a bound already in the past - it has nothing left to change', async () => {
    const { adapter } = seed([
      { expiresAt: new Date(NOW - HOUR), roleId: 'editor' },
      { expiresAt: new Date(NOW + HOUR), roleId: 'viewer' },
    ])
    expect(await adapter.getSubjectGrantBoundary('sub-1')).toBe(NOW + HOUR)
  })

  it('names a bound at exactly now, which a roles read a tick earlier counted live', async () => {
    const { adapter } = seed([{ expiresAt: new Date(NOW), roleId: 'editor' }])
    expect(await adapter.getSubjectGrantBoundary('sub-1')).toBe(NOW)
  })

  it('names a grant that ended in the tick between the roles read and its own read', async () => {
    const { adapter } = seed([{ expiresAt: new Date(NOW + 1), roleId: 'editor' }])
    expect(await adapter.getSubjectRoles('sub-1')).toEqual(['editor'])
    vi.setSystemTime(NOW + 2)
    expect(await adapter.getSubjectGrantBoundary('sub-1')).toBe(NOW + 1)
  })

  it('refuses an unreadable bound, which no read takes as a row', async () => {
    const { adapter } = seed([
      { expiresAt: 'whenever', roleId: 'editor' },
      { expiresAt: new Date(NOW + HOUR), roleId: 'viewer' },
    ])
    await expect(adapter.getSubjectGrantBoundary('sub-1')).rejects.toThrow('IAM_DRIZZLE_TIMESTAMP_UNREADABLE')
  })

  it('ignores postgres `infinity`, which is a bound that never arrives', async () => {
    // INFO: node-postgres parses `infinity` to the JS number, which `_isActive` reads as "always".
    const { adapter } = seed([{ expiresAt: Number.POSITIVE_INFINITY, roleId: 'editor' }])
    expect(await adapter.getSubjectGrantBoundary('sub-1')).toBeNull()
  })

  it('reads only the subject it was asked about', async () => {
    const mock = makeMock()
    mock.assignments.push({
      expiresAt: new Date(NOW + HOUR),
      id: 'a1',
      roleId: 'editor',
      scope: null,
      subjectId: 'sub-1',
    })
    mock.assignments.push({
      expiresAt: new Date(NOW + 60_000),
      id: 'a2',
      roleId: 'editor',
      scope: null,
      subjectId: 'sub-2',
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectGrantBoundary('sub-1')).toBe(NOW + HOUR)
  })

  it('names the end of a grant that ends while its rows are read, since the roles read counted it live', async () => {
    const mock = makeMock()
    mock.assignments.push({
      expiresAt: new Date(NOW + 10),
      id: 'a1',
      roleId: 'editor',
      scope: null,
      subjectId: 'sub-1',
    })
    const select = mock.config.db.select.bind(mock.config.db)
    // The read answers once the clock has passed the grant's end.
    Object.assign(mock.config.db, {
      select: () => ({
        from: (table: unknown) => {
          const query = select().from(table)
          return {
            where: (c: unknown) => ({
              then: (ok: (rows: unknown) => unknown) => {
                vi.setSystemTime(NOW + 20)
                return query.where(c).then(ok)
              },
            }),
          }
        },
      }),
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    expect(await adapter.getSubjectGrantBoundary('sub-1')).toBe(NOW + 10)
  })

  it('is null for a subject id nothing is stored under', async () => {
    const { adapter } = seed([{ expiresAt: new Date(NOW + HOUR), roleId: 'editor' }])
    expect(await adapter.getSubjectGrantBoundary('nobody')).toBeNull()
    expect(await adapter.getSubjectGrantBoundary('')).toBeNull()
  })
})

// `startsAt >= expiresAt` is an empty window that would store a dead grant and report success. The shipped
// schemas CHECK it, but callers can bring their own table, so the code refuses it too.
describe('IamDrizzleAdapter refuses a window it could never honour', () => {
  const NOW = Date.UTC(2026, 5, 1, 9, 0, 0)

  // An hour before NOW, so an end at NOW is still ahead: an end already past is refused on its own.
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(NOW - HOUR)
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('refuses a window that ends before it starts, and stores nothing', async () => {
    const mock = makeMock()
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await expect(
      adapter.assignRole('sub-1', 'editor', undefined, {
        expiresAt: new Date(NOW),
        startsAt: new Date(NOW + HOUR),
      }),
    ).rejects.toThrow('IAM_ASSIGN_WINDOW_EMPTY')
    expect(mock.assignments).toEqual([])
  })

  it('refuses a zero-length window, which is never active either', async () => {
    const mock = makeMock()
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await expect(
      adapter.assignRole('sub-1', 'editor', undefined, { expiresAt: new Date(NOW), startsAt: new Date(NOW) }),
    ).rejects.toThrow('IAM_ASSIGN_WINDOW_EMPTY')
    expect(mock.assignments).toEqual([])
  })

  it.each(['startsAt', 'expiresAt'] as const)('refuses an Invalid Date in %s', async (field) => {
    const mock = makeMock()
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    try {
      await adapter.assignRole('sub-1', 'editor', undefined, { [field]: new Date('nope') })
      expect.unreachable()
    } catch (err) {
      expect(metaOf(err as IamError<'IAM_ASSIGN_WINDOW_INVALID_DATE'>, 'IAM_ASSIGN_WINDOW_INVALID_DATE').field).toBe(
        field,
      )
    }
    expect(mock.assignments).toEqual([])
  })

  it('does not repeat the caller-supplied instants back in the message', async () => {
    const mock = makeMock()
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const startsAt = new Date(NOW + HOUR)
    await expect(
      adapter.assignRole('sub-1', 'editor', undefined, { expiresAt: new Date(NOW), startsAt }),
    ).rejects.toThrow(expect.not.stringContaining(startsAt.toISOString()))
  })

  it('a one-millisecond window is legal - it is short, not empty', async () => {
    const mock = makeMock()
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await adapter.assignRole('sub-1', 'editor', undefined, {
      expiresAt: new Date(NOW + 1),
      startsAt: new Date(NOW),
    })
    expect(mock.assignments).toHaveLength(1)
  })

  it.each([
    ['only a start', { startsAt: new Date(NOW) }],
    ['only an expiry', { expiresAt: new Date(NOW) }],
    ['neither', {}],
  ])('leaves %s alone', async (_label, opts) => {
    const mock = makeMock()
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await adapter.assignRole('sub-1', 'editor', undefined, opts)
    expect(mock.assignments).toHaveLength(1)
  })

  it('refuses the whole batch when one row carries an impossible window', async () => {
    const mock = makeMock()
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await expect(
      adapter.assignRoleMany([
        { roleId: 'editor', subjectId: 'sub-1' },
        {
          opts: { expiresAt: new Date(NOW), startsAt: new Date(NOW + HOUR) },
          roleId: 'viewer',
          subjectId: 'sub-2',
        },
      ]),
    ).rejects.toThrow('IAM_ASSIGN_WINDOW_EMPTY')
    expect(mock.assignments, 'a refused batch must not land its good rows either').toEqual([])
  })
})

/** Epoch ms of a UTC instant, with years 0 to 99 as they are, which `Date.UTC` reads as 1900 to 1999. */
function utc(year: number, month: number, day: number, h = 0, min = 0, sec = 0, ms = 0): number {
  const at = new Date(0)
  at.setUTCFullYear(year, month - 1, day)
  at.setUTCHours(h, min, sec, ms)
  return at.getTime()
}

describe('the Postgres schema reads a grant bound as the instant it holds', () => {
  // node-postgres and postgres.js hand a `timestamptz` to drizzle as the text the session prints, in its DateStyle.
  const read = (value: unknown): unknown => iamAssignments.expiresAt.mapFromDriverValue(value as string)
  const instant = (value: unknown): number => {
    const got = read(value)
    return got instanceof Date ? got.getTime() : (got as number)
  }
  const JAN_5 = utc(2027, 1, 5)

  it.each([
    ['ISO in UTC, as initdb sets it', '2027-01-05 00:00:00+00', JAN_5],
    ['ISO in Asia/Shanghai', '2027-01-05 08:00:00+08', JAN_5],
    ['ISO in America/St_Johns', '2027-01-04 20:30:00-03:30', JAN_5],
    ['ISO with microseconds, of which the milliseconds are kept', '2027-01-05 00:00:00.123456+00', JAN_5 + 123],
    ['ISO in a POSIX zone, which still prints the offset it keeps', '2027-01-05 08:00:00+08', JAN_5],
    ['a year from 1 to 99, which new Date reads as another year', '0049-06-01 00:00:00+00', utc(49, 6, 1)],
    ['year 1', '0001-12-31 00:00:00+00', utc(1, 12, 31)],
    [
      'an offset in seconds, as Postgres prints local mean time',
      '1880-01-01 00:00:00+08:05:43',
      utc(1879, 12, 31, 15, 54, 17),
    ],
    ['a year before Christ', '0044-03-15 00:00:00+00 BC', utc(-43, 3, 15)],
    ['a year past 9999', '10000-01-01 00:00:00+00', utc(10000, 1, 1)],
    // Read as the hours past midnight there, it was past the range a Date holds, and its ban was lifted.
    ['the last instant a Date holds, as an east-of-UTC session prints it', '275760-09-13 02:00:00+02', 8.64e15],
  ])('reads %s', (_label, text, at) => {
    expect(instant(text)).toBe(at)
  })

  it.each([
    ['SQL, DMY, which prints the 5th of January as SQL, MDY prints the 1st of May', '05/01/2027 00:00:00 UTC'],
    ['SQL, MDY, for the same reason', '01/05/2027 00:00:00 UTC'],
    ['SQL in Asia/Shanghai, whose CST is also US Central', '01/05/2027 08:00:00 CST'],
    ['Postgres in Asia/Taipei, for the same reason', 'Tue Jan 05 08:00:00 2027 CST'],
    ['German in Europe/Berlin, an abbreviation it cannot place', '05.01.2027 01:00:00 CET'],
    // A POSIX zone such as `UTC-8` is 8 hours east, and German and Postgres print it as `UTC`: the word is the zone's
    // name, not its offset. ISO prints the offset itself.
    ['German in the POSIX zone UTC-8, which it prints as UTC', '05.01.2027 08:00:00 UTC'],
    ['German in Europe/London in winter', '05.01.2027 00:00:00 GMT'],
    ['Postgres, DMY', 'Tue 05 Jan 00:00:00 2027 UTC'],
    ['Postgres, MDY', 'Tue Jan 05 00:00:00 2027 UTC'],
    ['Postgres in a zone whose abbreviation is an offset', 'Tue Jan 05 04:00:00 2027 +04'],
    ['a year past the range a Date holds', '275760-09-14 00:00:00+00'],
    ['SQL in America/New_York', '04/01/2027 19:00:00 EST'],
    ['text that is no time', 'whenever'],
    ['a day that does not exist', '2027-02-30 00:00:00+00'],
  ])('refuses %s, rather than read another instant', (_label, text) => {
    try {
      read(text)
      expect.unreachable()
    } catch (err) {
      expect((err as IamError).code).toBe('IAM_DRIZZLE_TIMESTAMP_UNREADABLE')
    }
  })

  it('keeps infinity and -infinity, which node-postgres hands over as text', () => {
    expect(read('infinity')).toBe(Number.POSITIVE_INFINITY)
    expect(read('-infinity')).toBe(Number.NEGATIVE_INFINITY)
  })

  it('keeps the Date and the infinities that bun-sql hands over', () => {
    const at = new Date(JAN_5)
    expect(read(at)).toBe(at)
    expect(read(Number.POSITIVE_INFINITY)).toBe(Number.POSITIVE_INFINITY)
    expect(read(Number.NEGATIVE_INFINITY)).toBe(Number.NEGATIVE_INFINITY)
  })

  it('refuses an Invalid Date, which bun-sql hands over for a bound past the range a Date holds', () => {
    try {
      read(new Date(Number.NaN))
      expect.unreachable()
    } catch (err) {
      expect((err as IamError).code).toBe('IAM_DRIZZLE_TIMESTAMP_UNREADABLE')
    }
  })

  /** A pg-proxy drizzle whose every assignment read answers one grant of `editor` to alice, with `expires` as its end. */
  function adapterReading(expires: unknown) {
    const db = drizzle(async (query) => {
      if (!/from "iam_assignments"/.test(query)) return { rows: [] }
      const stamp = '2026-12-01 00:00:00+00'
      return { rows: [['a1', 'alice', 'editor', null, null, expires, null, null, null, stamp, stamp]] }
    })
    return new IamDrizzleAdapter({
      db,
      dialect: 'pg',
      ops: { and, eq },
      tables: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
    })
  }

  describe('through the adapter', () => {
    beforeEach(() => {
      vi.useFakeTimers()
      vi.setSystemTime(utc(2027, 2, 1))
      vi.spyOn(console, 'warn').mockImplementation(() => {})
    })
    afterEach(() => {
      vi.useRealTimers()
      vi.restoreAllMocks()
    })

    it('refuses the load under DateStyle German, whose UTC may name a zone 8 hours away', async () => {
      const adapter = adapterReading('05.01.2027 00:00:00 UTC')
      await expect(adapter.getSubjectRoles('alice')).rejects.toThrow('IAM_DRIZZLE_TIMESTAMP_UNREADABLE')
    })

    it('refuses the load of a ban that ends past the range a Date holds, rather than lift it', async () => {
      const adapter = adapterReading('294276-12-31 23:59:59+00')
      await expect(adapter.getSubjectRoles('alice')).rejects.toThrow('IAM_DRIZZLE_TIMESTAMP_UNREADABLE')
    })

    it('refuses the load under DateStyle SQL, DMY, so the check is denied', async () => {
      const adapter = adapterReading('05/01/2027 00:00:00 UTC')
      await expect(adapter.getSubjectRoles('alice')).rejects.toThrow('IAM_DRIZZLE_TIMESTAMP_UNREADABLE')
      await expect(adapter.getSubjectGrantBoundary('alice')).rejects.toThrow('IAM_DRIZZLE_TIMESTAMP_UNREADABLE')
    })

    // A write that landed and then failed on reading a bound back told the admin a revoke or a grant failed, with no
    // event, though the row was gone or stored.
    it('lands a revoke and a grant under a DateStyle it cannot read, and reports each as done', async () => {
      const german = '05.01.2027 00:00:00 UTC'
      /** The grant as the session prints it, by column name. */
      const grant: Record<string, unknown> = {
        attributes: null,
        created_at: german,
        created_by: null,
        expires_at: german,
        id: 'a1',
        role_id: 'editor',
        scope: null,
        starts_at: german,
        subject_id: 'alice',
        updated_at: german,
        updated_by: null,
      }
      const columnsOf = (list: string) => list.split(', ').map((c) => c.replace(/^.*"(\w+)"$/, '$1'))
      let readsOfGrants = 0
      const db = drizzle(async (query) => {
        if (/^select .* from "iam_roles"/.test(query)) {
          return { rows: [['editor', 'Editor', null, '[]', '[]', null, null, null, null, 'x', 'x']] }
        }
        if (/^select .* from "iam_assignments"/.test(query)) {
          // The revoke's read of the subject's grant keys, which holds no bound.
          if (!query.includes('"expires_at"')) return { rows: [] }
          // No grant before the insert; any read after it finds the grant, with its bounds as the session prints them.
          readsOfGrants++
          const list = /^select (.*) from "iam_assignments"/.exec(query)?.[1] ?? ''
          return { rows: readsOfGrants === 1 ? [] : [columnsOf(list).map((c) => grant[c])] }
        }
        const returning = / returning (.*)$/.exec(query)?.[1]
        if (returning !== undefined) return { rows: [columnsOf(returning).map((c) => grant[c])] }
        return { rows: [] }
      })
      const adapter = new IamDrizzleAdapter({
        db,
        dialect: 'pg',
        ops: { and, eq },
        tables: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
      })

      expect(await adapter.revokeRoleMany([{ roleId: 'editor', subjectId: 'alice' }])).toEqual([0])
      await expect(adapter.assignRole('alice', 'editor')).resolves.toBeUndefined()
    })

    // SECURITY: a `uuid` scope column of your own keeps a scope in lower case, and the engine matches scopes exactly, so
    // a ban granted at the scope as the app spells it was stored, reported done, and never applied.
    it('deletes and refuses a grant RETURNING names at another spelling of its scope', async () => {
      const asked = '0190E4F2-0000-7000-8000-00000000000A'
      const statements: string[] = []
      const db = drizzle(async (query, params) => {
        statements.push(query)
        if (/^select .* from "iam_roles"/.test(query)) {
          return { rows: [['editor', 'Editor', null, '[]', '[]', null, null, null, null, 'x', 'x']] }
        }
        if (/^insert into "iam_assignments"/.test(query)) {
          expect(params).toContain(asked)
          return { rows: [['a1', 'editor', asked.toLowerCase(), 'alice']] }
        }
        return { rows: [] }
      })
      const adapter = new IamDrizzleAdapter({
        db,
        dialect: 'pg',
        ops: { and, eq },
        tables: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
      })

      const err = await adapter.assignRole('alice', 'editor', asked).catch((e: unknown) => e)

      expect(hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') && err.meta).toEqual({
        name: 'scope',
        reason: 'collides',
      })
      expect(statements.filter((q) => q.startsWith('delete'))).toEqual([
        'delete from "iam_assignments" where "iam_assignments"."id" = $1',
      ])
    })

    it('reads a grant that never ends as live on bun-sql', async () => {
      const adapter = adapterReading(Number.POSITIVE_INFINITY)
      expect(await adapter.getSubjectRoles('alice')).toEqual(['editor'])
    })
  })
})
