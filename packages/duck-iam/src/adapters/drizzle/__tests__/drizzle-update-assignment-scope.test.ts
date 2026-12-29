// INFO: `eq(col, null)` is not `IS NULL` in SQL, so `updateAssignmentScope` needs `ops.isNull` for unscoped rows.
// Without it the method returns false and the engine writes nothing.
import { and, eq, isNull, or } from 'drizzle-orm'
import { drizzle } from 'drizzle-orm/pg-proxy'
import { beforeEach, describe, expect, it } from 'vitest'
import { type IamError, metaOf } from '../../../core/errors'
import { type IamDrizzle, IamDrizzleAdapter } from '../index'
import { iamAssignments, iamPolicies, iamRoles, iamSubjectAttrs } from '../pg'
import { fakeSql } from './fake-sql'

type A = 'read'
type R = 'post'
type Ro = 'editor'
type S = 'org-1' | 'org-2'

interface Row {
  [key: string]: unknown
}

type Condition =
  | { kind: 'eq'; col: string; val: unknown }
  | { kind: 'and'; conds: Condition[] }
  | { kind: 'isNull'; col: string }

function rowMatches(row: Row, cond: Condition | undefined): boolean {
  if (!cond) return true
  if (cond.kind === 'and') return cond.conds.every((c) => rowMatches(row, c))
  if (cond.kind === 'isNull') return row[cond.col] == null
  return row[cond.col] === cond.val
}

/** `withoutId`: a table of your own with no `id` column, and no key on the grant. */
function makeMock({ withoutId = false }: { withoutId?: boolean } = {}) {
  const assignments: Row[] = []
  /** Runs once, after the read it counts down to: a writer that changes the rows between the move's reads and writes. */
  let afterRead: (() => void) | undefined
  let readsLeft = 0
  const col = (name: string) => ({ __col: name })
  const colName = (c: unknown): string => (c as { __col: string }).__col

  const tableRefs = {
    assignments: {
      attributes: col('attributes'),
      expiresAt: col('expiresAt'),
      ...(!withoutId && { id: col('id') }),
      roleId: col('roleId'),
      scope: col('scope'),
      startsAt: col('startsAt'),
      subjectId: col('subjectId'),
    },
  } as unknown as IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'pg'>['tables']

  const buildSelect = () => {
    let where: Condition | undefined
    const run = () => {
      const rows = assignments.filter((r) => rowMatches(r, where))
      readsLeft--
      if (readsLeft === 0) {
        const racer = afterRead
        afterRead = undefined
        racer?.()
      }
      return rows
    }
    const chain = {
      where(c: Condition) {
        where = c
        return chain
      },
      limit(n: number) {
        return Promise.resolve(run().slice(0, n))
      },
      then(onFulfilled: (v: Row[]) => unknown) {
        return Promise.resolve(run()).then(onFulfilled)
      },
    }
    return chain
  }

  const config: IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'pg'> = {
    db: {
      select: () => ({ from: () => buildSelect() }),
      insert: () => ({ values: () => ({ onConflictDoNothing: () => Promise.resolve() }) }),
      // Each write names the rows it touched, as `RETURNING` does.
      update: () => ({
        set: (data: Record<string, unknown>) => ({
          where: (c: Condition) => {
            const touched = assignments.filter((row) => rowMatches(row, c))
            for (const row of touched) Object.assign(row, data)
            const done = Promise.resolve(undefined)
            return { returning: () => Promise.resolve(touched), then: done.then.bind(done) }
          },
        }),
      }),
      delete: () => ({
        where: (c: Condition) => {
          const touched: Row[] = []
          for (let i = assignments.length - 1; i >= 0; i--) {
            const row = assignments[i]
            if (row && rowMatches(row, c)) touched.push(...assignments.splice(i, 1))
          }
          const done = Promise.resolve(undefined)
          return { returning: () => Promise.resolve(touched), then: done.then.bind(done) }
        },
      }),
    } as unknown as IamDrizzle.AnyDrizzleDb,
    tables: tableRefs,
    ops: {
      eq: (c: unknown, val: unknown) => fakeSql({ kind: 'eq', col: colName(c), val } satisfies Condition),
      and: (...conds) =>
        ({ kind: 'and', conds: conds.filter(Boolean) }) as unknown as ReturnType<
          IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'pg'>['ops']['and']
        >,
      isNull: (c) => ({ kind: 'isNull', col: colName(c) }) as never,
    },
  }

  return {
    assignments,
    config,
    raceAfterRead: (racer: () => void, reads = 1) => {
      afterRead = racer
      readsLeft = reads
    },
  }
}

const HOUR = 60 * 60 * 1000

describe('IamDrizzleAdapter.updateAssignmentScope', () => {
  let mock: ReturnType<typeof makeMock>

  beforeEach(() => {
    mock = makeMock()
    mock.assignments.push({ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1' })
  })

  it('moves the row to the new scope in place, preserving its id', async () => {
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const moved = await adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', 'org-2')
    expect(moved).toBe(true)
    expect(mock.assignments).toEqual([{ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-2' }])
  })

  it('records the actor in updated_by when supplied', async () => {
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    await adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', 'org-2', 'admin-1')
    expect(mock.assignments[0]?.updatedBy).toBe('admin-1')
  })

  it('moves a global (unscoped) assignment via IS NULL matching', async () => {
    mock.assignments[0] = { id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: null }
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const moved = await adapter.updateAssignmentScope('sub-1', 'editor', undefined, 'org-2')
    expect(moved).toBe(true)
    expect(mock.assignments[0]?.scope).toBe('org-2')
  })

  it('drops the source row instead of erroring when the target scope is already granted', async () => {
    mock.assignments.push({ id: 'a2', subjectId: 'sub-1', roleId: 'editor', scope: 'org-2' })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const moved = await adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', 'org-2')
    expect(moved).toBe(true)
    expect(mock.assignments).toEqual([{ id: 'a2', subjectId: 'sub-1', roleId: 'editor', scope: 'org-2' }])
  })

  it('clears a stale (elapsed) target row and moves the source into its place, rather than dropping the live source', async () => {
    mock.assignments.push({
      id: 'a2',
      subjectId: 'sub-1',
      roleId: 'editor',
      scope: 'org-2',
      expiresAt: new Date(Date.now() - HOUR),
    })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const moved = await adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', 'org-2')
    expect(moved).toBe(true)
    expect(mock.assignments).toEqual([{ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-2' }])
  })

  // The source row is also the row at the target, and dropping it as a conflict would take the grant away.
  it('keeps the row, its id and its window when the grant moves to the scope it already has', async () => {
    const startsAt = new Date(Date.now() + HOUR)
    mock.assignments.push({ id: 'a2', subjectId: 'sub-1', roleId: 'editor', scope: null, startsAt })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const moved = [
      await adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', 'org-1', 'admin-1'),
      await adapter.updateAssignmentScope('sub-1', 'editor', undefined, undefined),
    ]
    expect({ moved, rows: mock.assignments }).toEqual({
      moved: [true, true],
      rows: [
        { id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1', updatedBy: 'admin-1' },
        { id: 'a2', subjectId: 'sub-1', roleId: 'editor', scope: null, startsAt },
      ],
    })
  })

  it('returns false when no assignment matches the source scope', async () => {
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)
    const moved = await adapter.updateAssignmentScope('sub-1', 'editor', 'org-2', 'org-1')
    expect(moved).toBe(false)
    expect(mock.assignments).toEqual([{ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1' }])
  })

  // SECURITY: `false` reads as "no such grant", and the engine reported every move applied while the grant stayed.
  it('throws without ops.isNull, leaving the row untouched', async () => {
    const { isNull, ...opsWithoutIsNull } = mock.config.ops
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>({ ...mock.config, ops: opsWithoutIsNull })
    const err = await adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', 'org-2').catch((e: unknown) => e)
    expect(metaOf(err as IamError<'IAM_ENGINE_INVALID_CONFIG'>, 'IAM_ENGINE_INVALID_CONFIG')).toMatchObject({
      field: 'ops.isNull',
    })
    expect(mock.assignments).toEqual([{ id: 'a1', subjectId: 'sub-1', roleId: 'editor', scope: 'org-1' }])
  })
})

describe('IamDrizzleAdapter.updateAssignmentScope onto a grant the subject holds', () => {
  let mock: ReturnType<typeof makeMock>
  const code = (call: Promise<unknown>) =>
    call.then(
      (moved) => moved,
      (err: unknown) => ({ code: (err as IamError).code, meta: (err as IamError).meta }),
    )

  beforeEach(() => {
    mock = makeMock()
  })

  // SECURITY: the source row was dropped as a duplicate, so a ban ending tonight, moved onto a grant that never ends,
  // became that grant, and a bag the target lacked was lost.
  it.each([
    ['an end of its own', { expiresAt: new Date(Date.now() + HOUR) }, {}, ['expiresAt']],
    ['a bag of its own', { attributes: { risk: 90 } }, {}, ['attributes']],
    ['no end, onto one with an end', {}, { expiresAt: new Date(Date.now() + HOUR) }, ['expiresAt']],
    // A grant whose start is still ahead is held, as for assignRole, not cleared as an elapsed one.
    ['no window, onto one booked ahead', {}, { startsAt: new Date(Date.now() + HOUR) }, ['startsAt']],
  ])('refuses a source with %s and keeps both rows', async (_label, source, target, fields) => {
    mock.assignments.push({ id: 'a1', roleId: 'editor', scope: 'org-1', subjectId: 'sub-1', ...source })
    mock.assignments.push({ id: 'a2', roleId: 'editor', scope: 'org-2', subjectId: 'sub-1', ...target })
    const before = structuredClone(mock.assignments)
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)

    expect(await code(adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', 'org-2'))).toEqual({
      code: 'IAM_ASSIGN_GRANT_HELD',
      meta: { adapter: 'drizzle', fields },
    })
    expect(mock.assignments).toEqual(before)
  })

  it('takes a source with the same terms as the held grant as moved, and keeps the target row', async () => {
    const startsAt = new Date(Date.now() + HOUR)
    mock.assignments.push({ id: 'a1', roleId: 'editor', scope: 'org-1', startsAt, subjectId: 'sub-1' })
    mock.assignments.push({ id: 'a2', roleId: 'editor', scope: 'org-2', startsAt, subjectId: 'sub-1' })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)

    expect(await adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', 'org-2')).toBe(true)
    expect(mock.assignments).toEqual([{ id: 'a2', roleId: 'editor', scope: 'org-2', startsAt, subjectId: 'sub-1' }])
  })

  // An audit log that follows the result placed a grant at the new scope that a revoke had just removed.
  it.each([
    ['the scope is free', false],
    ['the scope holds the grant', true],
  ])('returns false when a revoke takes the source between the read and the write, and %s', async (_label, held) => {
    mock.assignments.push({ id: 'a1', roleId: 'editor', scope: 'org-1', subjectId: 'sub-1' })
    if (held) mock.assignments.push({ id: 'a2', roleId: 'editor', scope: 'org-2', subjectId: 'sub-1' })
    mock.raceAfterRead(() => mock.assignments.splice(0, 1))
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)

    expect(await adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', 'org-2')).toBe(false)
  })

  // SECURITY: the clearing delete took every row at the target, so a ban granted there between the move's reads and
  // its writes was erased with the ended grant the move had read.
  it.each([
    ['by its id', false],
    ['by its key and its end, on a table without an id', true],
  ])(
    'clears only the ended row it read, %s, so a grant stored at the target meanwhile stays',
    async (_l, withoutId) => {
      mock = makeMock({ withoutId })
      const id = (value: string) => (withoutId ? {} : { id: value })
      const ended = new Date(Date.now() - HOUR)
      mock.assignments.push({ ...id('a1'), roleId: 'editor', scope: 'org-1', subjectId: 'sub-1' })
      mock.assignments.push({ ...id('a2'), expiresAt: ended, roleId: 'editor', scope: 'org-2', subjectId: 'sub-1' })
      // After the second read, of the target: a writer clears the ended grant there and stores a ban that never ends.
      mock.raceAfterRead(() => {
        mock.assignments.splice(1, 1)
        mock.assignments.push({ ...id('a3'), createdBy: 'racer', roleId: 'editor', scope: 'org-2', subjectId: 'sub-1' })
      }, 2)
      const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)

      await adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', 'org-2')

      expect(mock.assignments.filter((r) => r.createdBy === 'racer')).toEqual([
        { ...id('a3'), createdBy: 'racer', roleId: 'editor', scope: 'org-2', subjectId: 'sub-1' },
      ])
    },
  )

  // A table of your own without the unique key can hold the grant twice at one scope.
  it('refuses when any held row at the target differs from the source, not only the first row read', async () => {
    mock.assignments.push({ id: 'a1', roleId: 'editor', scope: 'org-1', subjectId: 'sub-1' })
    const ended = new Date(Date.now() - HOUR)
    mock.assignments.push({ expiresAt: ended, id: 'a2', roleId: 'editor', scope: 'org-2', subjectId: 'sub-1' })
    const later = new Date(Date.now() + HOUR)
    mock.assignments.push({ expiresAt: later, id: 'a3', roleId: 'editor', scope: 'org-2', subjectId: 'sub-1' })
    const before = structuredClone(mock.assignments)
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)

    expect(await code(adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', 'org-2'))).toEqual({
      code: 'IAM_ASSIGN_GRANT_HELD',
      meta: { adapter: 'drizzle', fields: ['expiresAt'] },
    })
    expect(mock.assignments).toEqual(before)
  })

  it('refuses when a held row at the target differs from any of two source rows', async () => {
    const later = new Date(Date.now() + HOUR)
    mock.assignments.push({ id: 'a1', roleId: 'editor', scope: 'org-1', subjectId: 'sub-1' })
    mock.assignments.push({ expiresAt: later, id: 'a2', roleId: 'editor', scope: 'org-1', subjectId: 'sub-1' })
    mock.assignments.push({ id: 'a3', roleId: 'editor', scope: 'org-2', subjectId: 'sub-1' })
    const before = structuredClone(mock.assignments)
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)

    expect(await code(adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', 'org-2'))).toMatchObject({
      code: 'IAM_ASSIGN_GRANT_HELD',
    })
    expect(mock.assignments).toEqual(before)
  })

  it('clears every ended row at the target, and only those, then moves the source', async () => {
    const ended = new Date(Date.now() - HOUR)
    mock.assignments.push({ id: 'a1', roleId: 'editor', scope: 'org-1', subjectId: 'sub-1' })
    mock.assignments.push({ expiresAt: ended, id: 'a2', roleId: 'editor', scope: 'org-2', subjectId: 'sub-1' })
    mock.assignments.push({ expiresAt: ended, id: 'a3', roleId: 'editor', scope: 'org-2', subjectId: 'sub-1' })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)

    expect(await adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', 'org-2')).toBe(true)
    expect(mock.assignments).toEqual([{ id: 'a1', roleId: 'editor', scope: 'org-2', subjectId: 'sub-1' }])
  })

  it('checks the bag of every source row on a move to no scope', async () => {
    mock.assignments.push({ id: 'a1', roleId: 'editor', scope: 'org-1', subjectId: 'sub-1' })
    mock.assignments.push({ attributes: { risk: 90 }, id: 'a2', roleId: 'editor', scope: 'org-1', subjectId: 'sub-1' })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)

    expect(await code(adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', undefined))).toEqual({
      code: 'IAM_ASSIGN_OPTIONS_UNSUPPORTED',
      meta: { adapter: 'drizzle', fields: ['attributes'] },
    })
    expect(mock.assignments.map((r) => r.scope)).toEqual(['org-1', 'org-1'])
  })

  // A grant's bag reaches conditions through `scopedRoles` only, so a move to no scope quietly unflagged the grant.
  it('refuses a move to no scope of a grant that holds a bag', async () => {
    mock.assignments.push({ attributes: { risk: 90 }, id: 'a1', roleId: 'editor', scope: 'org-1', subjectId: 'sub-1' })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)

    expect(await code(adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', undefined))).toEqual({
      code: 'IAM_ASSIGN_OPTIONS_UNSUPPORTED',
      meta: { adapter: 'drizzle', fields: ['attributes'] },
    })
    expect(mock.assignments[0]?.scope).toBe('org-1')
  })

  // node:sqlite reads `org\u0000x` back as `org`, where a revoke at `org\u0000x` never finds the grant.
  it('refuses a target scope a SQLite driver hands back as another', async () => {
    mock.assignments.push({ id: 'a1', roleId: 'editor', scope: 'org-1', subjectId: 'sub-1' })
    const adapter = new IamDrizzleAdapter<A, R, Ro, S>(mock.config)

    expect(await code(adapter.updateAssignmentScope('sub-1', 'editor', 'org-1', 'org\u0000x' as S))).toMatchObject({
      code: 'IAM_VALIDATION_FAILED',
    })
    expect(mock.assignments[0]?.scope).toBe('org-1')
  })
})

describe('IamDrizzleAdapter.updateAssignmentScope on Postgres, through the driver', () => {
  /** A Postgres stand-in that holds one grant at org-1, answering each statement's columns by name. */
  const postgres = () => {
    const statements: string[] = []
    const grant: Record<string, unknown> = {
      attributes: null,
      created_at: '2026-01-01 00:00:00+00',
      created_by: null,
      expires_at: null,
      id: 'a1',
      role_id: 'editor',
      scope: 'org-1',
      starts_at: null,
      subject_id: 'sub-1',
      updated_at: '2026-01-01 00:00:00+00',
      updated_by: null,
    }
    const columnsOf = (list: string) => list.split(', ').map((c) => c.replace(/^.*"(\w+)"$/, '$1'))
    const db = drizzle(async (query, params) => {
      statements.push(query)
      const select = /^select (.*?) from "iam_assignments"/.exec(query)
      // The source read finds the grant; the target read, by org-2, finds none.
      if (select) return { rows: params.includes('org-2') ? [] : [columnsOf(select[1] ?? '').map((c) => grant[c])] }
      const returning = / returning (.*)$/.exec(query)?.[1]
      return { rows: returning === undefined ? [] : [columnsOf(returning).map((c) => grant[c])] }
    })
    const adapter = (on: unknown) =>
      new IamDrizzleAdapter({
        db: on as typeof db,
        dialect: 'pg',
        ops: { and, eq, isNull, or },
        tables: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
      })
    return { adapter, db, statements }
  }

  // SECURITY: a revoke or a grant that landed between the move's reads and its writes was moved over or erased.
  it('reads with FOR UPDATE and writes inside one transaction where the driver opens one', async () => {
    const pg = postgres()
    const withTransactions = Object.assign(Object.create(pg.db), {
      transaction: async (body: (tx: unknown) => Promise<unknown>) => {
        pg.statements.push('begin')
        const result = await body(pg.db)
        pg.statements.push('commit')
        return result
      },
    })

    expect(await pg.adapter(withTransactions).updateAssignmentScope('sub-1', 'editor', 'org-1', 'org-2')).toBe(true)
    expect(pg.statements.map((q) => q.replace(/^(\w+).*?( for update)?$/, '$1$2'))).toEqual([
      'begin',
      'select for update',
      'select for update',
      'update',
      'commit',
    ])
  })

  it('CONTROL: still moves the grant on a driver that opens no transaction, as the Postgres proxy', async () => {
    const pg = postgres()

    expect(await pg.adapter(pg.db).updateAssignmentScope('sub-1', 'editor', 'org-1', 'org-2')).toBe(true)
    expect(pg.statements.map((q) => q.replace(/^(\w+).*?( for update)?$/, '$1$2'))).toEqual([
      'select',
      'select',
      'update',
    ])
  })
})
