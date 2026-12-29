import { and, eq, isNull, or } from 'drizzle-orm'
import { drizzle } from 'drizzle-orm/pg-proxy'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { hasIamErrorCode } from '../../../core/errors'
import { type IamDrizzle, IamDrizzleAdapter } from '../index'
import { iamAssignments, iamPolicies, iamRoles, iamSubjectAttrs } from '../pg'

type TestConfig = IamDrizzle.IConfig<IamDrizzle.AnyDrizzleDb, 'pg'>

type A = 'read'
type R = 'post'
type Ro = 'viewer'
type S = 'org-1'

interface Row {
  [key: string]: unknown
}

function makeMock(initialAttrs: Row[]) {
  const tableRefs = {
    policies: { id: { name: 'id' } },
    roles: { id: { name: 'id' } },
    assignments: {
      id: { name: 'id' },
      subjectId: { name: 'subjectId' },
      roleId: { name: 'roleId' },
      scope: { name: 'scope' },
    },
    attrs: { id: { name: 'id' }, subjectId: { name: 'subjectId' } },
  } as unknown as TestConfig['tables']

  const buildSelect = (table: Row[]) => {
    let lim: number | null = null
    let where: unknown = null
    const result = () => {
      let rows = table.filter((r) => {
        if (!where) return true
        const w = where as { type: string; args: [{ name: string }, unknown] }
        if (w.type === 'eq') return r[w.args[0].name] === w.args[1]
        return true
      })
      if (lim != null) rows = rows.slice(0, lim)
      return rows
    }
    const chain: {
      where: (c: unknown) => typeof chain
      limit: (n: number) => Promise<Row[]>
      then: (cb: (v: Row[]) => unknown) => Promise<unknown>
    } = {
      where(c) {
        where = c
        return chain
      },
      limit(n) {
        lim = n
        return Promise.resolve(result())
      },
      then(cb) {
        return Promise.resolve(result()).then(cb)
      },
    }
    return chain
  }

  const config: TestConfig = {
    db: {
      select: vi.fn(
        () =>
          ({
            from: () => buildSelect(initialAttrs),
          }) as unknown as ReturnType<TestConfig['db']['select']>,
      ) as unknown as TestConfig['db']['select'],
      insert: vi.fn(),
      update: vi.fn(),
      delete: vi.fn(),
    },
    tables: tableRefs,
    ops: {
      eq: (col: unknown, val: unknown) => ({ type: 'eq', args: [col, val] }) as never,
      and: (...conditions: unknown[]) => ({ type: 'and', args: conditions }) as never,
    },
  }
  return config
}

describe('IamDrizzleAdapter native JSONB shape validation', () => {
  let onPolicyErrorMock: ReturnType<typeof vi.fn<(err: Error, ctx: { adapter: 'drizzle'; rowId: string }) => void>>

  beforeEach(() => {
    onPolicyErrorMock = vi.fn<(err: Error, ctx: { adapter: 'drizzle'; rowId: string }) => void>()
  })

  function buildAdapter(initialAttrs: Row[]) {
    const config = makeMock(initialAttrs)
    return new IamDrizzleAdapter<A, R, Ro, S>({ ...config, onPolicyError: onPolicyErrorMock })
  }

  it('throws when native data column holds an array', async () => {
    const adapter = buildAdapter([{ subjectId: 'user-1', data: [1, 2, 3] }])
    await expect(adapter.getSubjectAttributes('user-1')).rejects.toMatchObject({ code: 'IAM_ATTRIBUTES_CORRUPT' })
    expect(onPolicyErrorMock).toHaveBeenCalled()
    const errArg = onPolicyErrorMock.mock.calls[0]?.[0] as Error | undefined
    expect(errArg).toBeInstanceOf(Error)
    expect(errArg?.message).toContain('must be a JSON object of scalar values (got array)')
  })

  it('throws when native data column holds a number', async () => {
    const adapter = buildAdapter([{ subjectId: 'user-1', data: 42 }])
    await expect(adapter.getSubjectAttributes('user-1')).rejects.toMatchObject({ code: 'IAM_ATTRIBUTES_CORRUPT' })
  })

  it('throws when native data column holds a boolean', async () => {
    const adapter = buildAdapter([{ subjectId: 'user-1', data: true }])
    await expect(adapter.getSubjectAttributes('user-1')).rejects.toMatchObject({ code: 'IAM_ATTRIBUTES_CORRUPT' })
  })

  // SECURITY: `data` is `.notNull()`, so a `null` is a stored `'null'::jsonb` and must throw, not read as `{}`
  // and drop deny rules. A subject with no attributes has no row and still reads `{}`.
  it('throws when the data column holds a stored JSON null', async () => {
    const adapter = buildAdapter([{ subjectId: 'user-1', data: null }])
    await expect(adapter.getSubjectAttributes('user-1')).rejects.toMatchObject({ code: 'IAM_ATTRIBUTES_CORRUPT' })
  })

  it('throws when the data column is undefined', async () => {
    const adapter = buildAdapter([{ subjectId: 'user-1', data: undefined }])
    await expect(adapter.getSubjectAttributes('user-1')).rejects.toMatchObject({ code: 'IAM_ATTRIBUTES_CORRUPT' })
  })

  it('accepts a valid native object', async () => {
    const adapter = buildAdapter([{ subjectId: 'user-1', data: { tier: 'gold', verified: true } }])
    await expect(adapter.getSubjectAttributes('user-1')).resolves.toEqual({
      tier: 'gold',
      verified: true,
    })
  })

  it('still validates the string-JSON path', async () => {
    const adapter = buildAdapter([{ subjectId: 'user-1', data: '"a string, not an object"' }])
    await expect(adapter.getSubjectAttributes('user-1')).rejects.toMatchObject({ code: 'IAM_ATTRIBUTES_CORRUPT' })
  })

  // Without `iamAssertAttributesParam`, a string would spread into per-character keys.
  it.each([
    ['a string', '"abc"'],
    ['an array', '[1,2]'],
    ['null', 'null'],
    ['a number', '7'],
  ])('setSubjectAttributes rejects %s', async (_label, json) => {
    const adapter = buildAdapter([])
    await expect(adapter.setSubjectAttributes('user-1', JSON.parse(json))).rejects.toThrow('IAM_ATTRIBUTES_INVALID')
  })

  // Control: the mock has no write path, so this still fails, but on the write rather than the guard.
  it('setSubjectAttributes lets a plain object past the guard', async () => {
    let message = ''
    try {
      await buildAdapter([]).setSubjectAttributes('user-1', { tier: 'gold' })
    } catch (err) {
      message = err instanceof Error ? err.message : String(err)
    }
    expect(message).not.toMatch(/must be a plain object/)
  })

  it('error text never echoes the raw column value', async () => {
    const secret = 'attacker-controlled-jsonb-value-secret-marker'
    const adapter = buildAdapter([{ subjectId: 'user-1', data: secret }])
    try {
      await adapter.getSubjectAttributes('user-1')
      throw new Error('expected throw')
    } catch (err) {
      const msg = (err as Error).message
      expect(msg).not.toContain(secret)
    }
  })
})

describe('JSON columns on Postgres with the shipped jsonb tables, through the driver', () => {
  /** A Postgres stand-in: logs each statement, finds one role, no grant and no bag, and echoes what a write returns. */
  const postgres = () => {
    const statements: { params: unknown[]; query: string }[] = []
    const stored: Record<string, unknown> = {
      id: 'editor',
      inherits: [],
      name: 'Editor',
      permissions: [{ action: 'read', resource: 'post' }],
      role_id: 'editor',
      scope: 'org-1',
      subject_id: 'u1',
    }
    const columnsOf = (list: string) => list.split(', ').map((c) => c.replace(/^.*"(\w+)"$/, '$1'))
    const db = drizzle(async (query, params) => {
      statements.push({ params, query })
      const select = /^select (.*?) from "(\w+)"/.exec(query)
      if (select) return { rows: select[2] === 'iam_roles' ? [columnsOf(select[1] ?? '').map((c) => stored[c])] : [] }
      const returning = / returning (.*)$/.exec(query)?.[1]
      return { rows: returning === undefined ? [] : [columnsOf(returning).map((c) => stored[c] ?? null)] }
    })
    const adapter = new IamDrizzleAdapter({
      db,
      dialect: 'pg',
      ops: { and, eq, isNull, or },
      tables: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
    })
    return { adapter, statements }
  }

  // SECURITY: drizzle's bun-sql driver stored each object handed to a jsonb column as a jsonb string, which a GIN
  // containment search over the rows, and the `||` merge of a bag, take as no object.
  it('writes every JSON value as its JSON text cast to jsonb', async () => {
    const pg = postgres()
    await pg.adapter.savePolicy({
      algorithm: 'deny-overrides',
      id: 'p1',
      name: 'P1',
      rules: [],
      targets: { actions: ['read'] },
    })
    await pg.adapter.saveRole({ id: 'editor', inherits: [], metadata: { tier: 1 }, name: 'Editor', permissions: [] })
    await pg.adapter.assignRole('u1', 'editor', 'org-1', { attributes: { risk: 1 } })
    await pg.adapter.setSubjectAttributes('u1', { suspended: true })

    // The policy and the role bind each column twice, in the insert and in its `on conflict` update.
    const written = pg.statements.filter(({ query }) => /^insert/.test(query))
    const cast = written.map(({ params, query }) =>
      [...query.matchAll(/\$(\d+)::jsonb/g)].map((m) => params[Number(m[1]) - 1]),
    )
    expect(cast.map((values) => values.length)).toEqual([4, 6, 1, 1])
    expect(new Set(cast.flat())).toEqual(
      new Set(['[]', '{"actions":["read"]}', '{"tier":1}', '{"risk":1}', '{"suspended":true}']),
    )
  })

  // SECURITY: the read, merge and upsert lost a suspension written at the same moment as a subject's first bag: both
  // read no row, and the later upsert wrote its own keys over the other's. No lock reaches a row not yet there.
  it('merges an attribute write in the upsert itself, so a write racing it keeps its keys', async () => {
    const pg = postgres()
    await pg.adapter.setSubjectAttributes('u1', { suspended: true })

    const write = pg.statements.find(({ query }) => /^insert/.test(query))
    expect(write?.query).toMatch(
      / on conflict \("subject_id"\) do update set "data" = \(case jsonb_typeof\("iam_subject_attrs"\."data"\) when 'string' then \("iam_subject_attrs"\."data" #>> '\{\}'\)::jsonb else "iam_subject_attrs"\."data" end\) \|\| excluded\."data"/,
    )
    expect(write?.params).toContain('{"suspended":true}')
  })
})

describe('grant keys over what a Postgres index entry holds', () => {
  /** A Postgres stand-in that finds one role and no grant, and refuses a key as Postgres does: SQLSTATE 54000. */
  const postgres = () => {
    const written: string[] = []
    const db = drizzle(async (query, params) => {
      if (/^select .* from "iam_roles"/.test(query)) {
        return { rows: [['editor', 'Editor', null, [], [], null, null, null, null, null, null]] }
      }
      if (/^(insert|update)/.test(query)) {
        written.push(query)
        const bytes = params.reduce<number>((n, p) => n + (typeof p === 'string' ? Buffer.byteLength(p) : 0), 0)
        if (bytes > 2600) {
          throw Object.assign(new Error('index row size 3032 exceeds btree version 4 maximum 2704'), { code: '54000' })
        }
      }
      // An insert of one row hands back the columns it names, from the values it bound.
      const insert = /^insert into "\w+" \((.*?)\) values \((.*?)\)/.exec(query)
      const returning = / returning (.*)$/.exec(query)?.[1]
      if (insert === null || returning === undefined) return { rows: [] }
      const names = (list: string) => list.split(', ').map((c) => c.replace(/^.*"(\w+)"$/, '$1'))
      const values = (insert[2] ?? '')
        .split(', ')
        .map((v) => (/^\$(\d+)/.test(v) ? params[Number(v.slice(1)) - 1] : null))
      const row = Object.fromEntries(names(insert[1] ?? '').map((c, i) => [c, values[i]]))
      return { rows: [names(returning).map((c) => row[c] ?? null)] }
    })
    const adapter = new IamDrizzleAdapter({
      db,
      dialect: 'pg',
      ops: { and, eq, isNull, or },
      tables: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
    })
    return { adapter, written }
  }
  const cjk = (n: number) => '\u4e00\u4e8c\u4e09'.repeat(Math.ceil(n / 3)).slice(0, n)
  const refusal = (run: () => Promise<unknown>) =>
    run().then(
      () => 'ok',
      (err: unknown) => (hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : String(err)),
    )

  // SECURITY: each part of a grant passed the length check of its column, and Postgres refused the key they make
  // together, or a subject id alone, with a raw 54000 the caller could not tell from an outage.
  it('refuses a grant whose key is over the index limit, before it writes', async () => {
    const pg = postgres()
    expect([
      await refusal(() => pg.adapter.assignRole(cjk(1000), 'editor')),
      await refusal(() => pg.adapter.assignRole(cjk(500), 'editor', cjk(500))),
      await refusal(() => pg.adapter.assignRoleMany([{ roleId: 'editor', scope: cjk(500), subjectId: cjk(500) }])),
      await refusal(() => pg.adapter.setSubjectAttributes(cjk(1000), { a: 1 })),
      pg.written,
    ]).toEqual([
      { length: 3006, name: 'subjectId, roleId, scope', reason: 'too-long' },
      { length: 3006, name: 'subjectId, roleId, scope', reason: 'too-long' },
      { length: 3006, name: 'subjectId, roleId, scope', reason: 'too-long' },
      { length: 3000, name: 'subjectId', reason: 'too-long' },
      [],
    ])
  })

  // A table of your own can carry an index the check does not know of, which Postgres refuses so.
  it('refuses with the same code when Postgres refuses the key with 54000 at the write', async () => {
    const pg = postgres()
    const err = await pg.adapter
      .assignRole(`${'a'.repeat(1080)}${cjk(500)}`, 'editor', 'org-1')
      .catch((e: unknown) => e)
    expect([hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') && err.meta, (err as Error).cause]).toEqual([
      { name: 'subjectId, roleId, scope', reason: 'too-long' },
      expect.objectContaining({ cause: expect.objectContaining({ code: '54000' }) }),
    ])
  })

  it('CONTROL: takes a grant whose key fits', async () => {
    const pg = postgres()
    expect(await refusal(() => pg.adapter.assignRole(cjk(400), 'editor', cjk(400)))).toBe('ok')
  })
})
