// `starts_at`/`expires_at` bound when an assignment is active; `attributes` carries per-grant data onto `IScopedRole`.
// All three are opt-in: a row with them NULL is an unbounded grant with no attributes.
import { and, eq } from 'drizzle-orm'
import { drizzle } from 'drizzle-orm/pg-proxy'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { IamError, metaOf } from '../../../core/errors'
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
    assignments: { id: col('id'), subjectId: col('subjectId'), roleId: col('roleId'), scope: col('scope') },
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
            ? { where: (c: { val?: unknown }) => ({ limit: () => Promise.resolve([{ id: c.val }]) }) }
            : buildSelect(),
      }),
      insert: () => ({
        values: (data: Record<string, unknown>) => ({
          onConflictDoNothing: () => {
            assignments.push({ id: `a${assignments.length + 1}`, ...data })
            return Promise.resolve()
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

  it('drops a corrupted attributes value without dropping the assignment, and reports it', async () => {
    mock.assignments.push({ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1', attributes: [1, 2, 3] })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const [scoped] = await adapter.getSubjectScopedRoles('sub-1')
    expect(scoped).toEqual({ role: 'editor', scope: 'org-1' })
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

  it('drops an invalid JSON string and reports it, instead of throwing', async () => {
    mock = makeMock('string')
    mock.assignments.push({
      id: 'a1',
      subjectId: 'sub-1',
      roleId: 'editor',
      scope: 'org-1',
      attributes: '{not valid json',
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const [scoped] = await adapter.getSubjectScopedRoles('sub-1')
    expect(scoped).toEqual({ role: 'editor', scope: 'org-1' })
    expect(mock.onPolicyError).toHaveBeenCalled()
  })

  it('drops a JSON string that parses to null, rather than treating it as {}', async () => {
    mock = makeMock('string')
    mock.assignments.push({ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1', attributes: 'null' })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const [scoped] = await adapter.getSubjectScopedRoles('sub-1')
    expect(scoped).toEqual({ role: 'editor', scope: 'org-1' })
    expect(mock.onPolicyError).toHaveBeenCalled()
  })

  it('drops a native number and reports it', async () => {
    mock.assignments.push({ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1', attributes: 42 })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const [scoped] = await adapter.getSubjectScopedRoles('sub-1')
    expect(scoped).toEqual({ role: 'editor', scope: 'org-1' })
    expect(mock.onPolicyError).toHaveBeenCalled()
  })

  it('drops a native boolean and reports it', async () => {
    mock.assignments.push({ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1', attributes: true })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const [scoped] = await adapter.getSubjectScopedRoles('sub-1')
    expect(scoped).toEqual({ role: 'editor', scope: 'org-1' })
    expect(mock.onPolicyError).toHaveBeenCalled()
  })

  it('a corrupted attributes value on one row does not affect a clean row for the same subject', async () => {
    mock.assignments.push(
      { id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1', attributes: [1, 2, 3] },
      { id: 'a2', subjectId: 'sub-1', roleId: 'viewer', scope: 'org-2', attributes: { department: 'sales' } },
    )
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const scoped = await adapter.getSubjectScopedRoles('sub-1')
    expect(scoped).toEqual([
      { role: 'editor', scope: 'org-1' },
      { role: 'viewer', scope: 'org-2', attributes: { department: 'sales' } },
    ])
  })

  it('falls back to subjectId in the error report when mysql leaves id null', async () => {
    mock.assignments.push({ id: null, subjectId: 'sub-1', roleId: 'editor', scope: 'org-1', attributes: [1, 2] })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await adapter.getSubjectScopedRoles('sub-1')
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

    it('reads a grant that never ends as live on bun-sql', async () => {
      const adapter = adapterReading(Number.POSITIVE_INFINITY)
      expect(await adapter.getSubjectRoles('alice')).toEqual(['editor'])
    })
  })
})
