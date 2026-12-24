import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { type IamError, metaOf } from '../../errors'
import { IamEngine } from '../engine'

// An invalid `subjectId` short-circuits evaluation; in development the deny must still be a complete `IDecision`.
describe('engine.check() with an invalid subjectId', () => {
  const adapter = new IamMemoryAdapter<'read', 'post', 'viewer', 'org'>({ roles: [], assignments: {}, policies: [] })
  const resource = { type: 'post' as const, attributes: {} }

  it('development: returns a full deny decision', async () => {
    const engine = new IamEngine<'read', 'post', 'viewer', 'org', 'development'>({
      adapter,
      cacheTTL: 0,
      mode: 'development',
    })
    const decision = await engine.check('', 'read', resource)
    expect(decision).toMatchObject({ allowed: false, effect: 'deny', reason: 'invalid subjectId', duration: 0 })
    expect(typeof decision.timestamp).toBe('number')
  })

  it('production: returns false', async () => {
    const engine = new IamEngine<'read', 'post', 'viewer', 'org', 'production'>({
      adapter,
      cacheTTL: 0,
      mode: 'production',
    })
    expect(await engine.check('', 'read', resource)).toBe(false)
  })
})

// SECURITY: Postgres, MySQL, SQLite and Redis keep a subject id as UTF-8, where half of a surrogate pair without the
// other half becomes U+FFFD. So `x\uD800` and `x\uDBFF` read the grants and attributes of `x\uFFFD`, and were allowed
// what it is. The engine refuses such an id when its cache misses, before it asks the adapter.
describe('a subject id that is not well-formed text', () => {
  const resource = { type: 'post' as const, attributes: {} }
  const IDS = ['x\uD800', 'x\uDBFF', 'x\uDC00', '\uDFFFx', 'x\uD800\uD800']
  const REFUSED = [
    'INVALID_TYPE at "subjectId": "subjectId" must be well-formed text: a store keeps text as UTF-8, where half of ' +
      'a surrogate pair becomes U+FFFD, so it would read the grants and attributes of another subject',
  ]

  function build<TMode extends 'development' | 'production'>(mode: TMode) {
    const adapter = new IamMemoryAdapter<'read', 'post', 'viewer', 'org'>({
      assignments: { 'x\uFFFD': ['viewer'], 'x\uD83D\uDE00': ['viewer'] },
      policies: [],
      roles: [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }],
    })
    const asked = [
      vi.spyOn(adapter, 'getSubjectRoles'),
      vi.spyOn(adapter, 'getSubjectScopedRoles'),
      vi.spyOn(adapter, 'getSubjectAttributes'),
    ]
    const errors: unknown[] = []
    const engine = new IamEngine<'read', 'post', 'viewer', 'org', TMode>({
      adapter,
      cacheTTL: 0,
      hooks: {
        onError: (err) => {
          errors.push(err)
        },
      },
      mode,
    })
    const issuesOf = (err: unknown) => metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED').issues
    return { asked, engine, errors, issuesOf }
  }

  it.each(IDS)('%j is refused before the adapter is asked, and the check denies with the reason', async (id) => {
    const { asked, engine, errors, issuesOf } = build('production')
    expect(await engine.can(id, 'read', resource)).toBe(false)
    expect(await engine.check(id, 'read', resource)).toBe(false)
    expect(errors.map(issuesOf)).toEqual([REFUSED, REFUSED])
    for (const read of asked) expect(read).not.toHaveBeenCalled()
  })

  it.each(IDS)(
    '%j: development answers a deny decision, permissions denies, and the other reads reject',
    async (id) => {
      const { asked, engine, errors, issuesOf } = build('development')
      expect(await engine.check(id, 'read', resource)).toMatchObject({ allowed: false, effect: 'deny' })
      expect(Object.values(await engine.permissions(id, [{ action: 'read', resource: 'post' }]))).toEqual([false])
      await expect(engine.getEffectiveRoles(id)).rejects.toThrow('IAM_VALIDATION_FAILED')
      await expect(engine.explain(id, 'read', resource)).rejects.toThrow('IAM_VALIDATION_FAILED')
      expect(errors.map(issuesOf)).toEqual([REFUSED, REFUSED])
      for (const read of asked) expect(read).not.toHaveBeenCalled()
    },
  )

  it('a whole surrogate pair is well-formed, and U+FFFD itself is an id like any other', async () => {
    const { engine, errors } = build('production')
    expect(await engine.can('x\uD83D\uDE00', 'read', resource)).toBe(true)
    expect(await engine.can('x\uFFFD', 'read', resource)).toBe(true)
    expect(errors).toEqual([])
  })

  // The id the caller passed is what is wrong, not the store, so the deny says 'input', as for an empty id, and an
  // alert on 'resolution', the label of an outage, does not fire for it.
  it.each(IDS)('%j is denied as input, not as a resolution failure', async (id) => {
    const { engine } = build('development')
    const denied: unknown[] = []
    const watched = new IamEngine<'read', 'post', 'viewer', 'org', 'development'>({
      adapter: new IamMemoryAdapter<'read', 'post', 'viewer', 'org'>({ assignments: {}, policies: [], roles: [] }),
      cacheTTL: 0,
      hooks: { onDeny: (_req, decision) => void denied.push(decision.failure) },
      mode: 'development',
    })
    expect(await engine.check(id, 'read', resource)).toMatchObject({ failure: 'input', reason: 'invalid subjectId' })
    await watched.can(id, 'read', resource)
    await watched.permissions(id, [{ action: 'read', resource: 'post' }])
    expect(denied).toEqual(['input', 'input'])
  })
})

// SECURITY: bun:sqlite drops a U+FEFF or U+FFFE at the start of a text it binds, so on Drizzle over bun:sqlite a check
// for `\uFEFFbob` read the grants and attributes of `bob`, with no write. Node's node:sqlite reads a text only up to
// U+0000, and Postgres refuses it. The engine refuses such an id when its cache misses, before it asks the adapter.
describe('a subject id that holds U+0000, or starts with U+FEFF or U+FFFE', () => {
  const resource = { type: 'post' as const, attributes: {} }
  const IDS = ['\uFEFFbob', '\uFFFEbob', '\uFEFF\uFEFFbob', 'bob\u0000', 'bob\u0000x']
  const REFUSED = [
    'INVALID_TYPE at "subjectId": "subjectId" must not hold U+0000 or start with U+FEFF or U+FFFE: Node\'s node:sqlite reads a ' +
      'text only up to U+0000, which Postgres refuses, and bun:sqlite drops a U+FEFF or U+FFFE at its start, so it ' +
      'would read the grants and attributes of another subject',
  ]

  function build() {
    const adapter = new IamMemoryAdapter<'read', 'post', 'viewer', 'org'>({
      assignments: { bob: ['viewer'] },
      policies: [],
      roles: [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }],
    })
    const asked = [
      vi.spyOn(adapter, 'getSubjectRoles'),
      vi.spyOn(adapter, 'getSubjectScopedRoles'),
      vi.spyOn(adapter, 'getSubjectAttributes'),
    ]
    const errors: unknown[] = []
    const failures: unknown[] = []
    const engine = new IamEngine<'read', 'post', 'viewer', 'org', 'development'>({
      adapter,
      cacheTTL: 0,
      hooks: {
        onDeny: (_req, decision) => void failures.push(decision.failure),
        onError: (err) => void errors.push(err),
      },
      mode: 'development',
    })
    const issuesOf = (err: unknown) => metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED').issues
    return { asked, engine, errors, failures, issuesOf }
  }

  it.each(IDS)('%j is refused before the adapter is asked, and denied as input', async (id) => {
    const { asked, engine, errors, failures, issuesOf } = build()
    expect(await engine.can(id, 'read', resource)).toBe(false)
    expect(await engine.check(id, 'read', resource)).toMatchObject({ allowed: false, failure: 'input' })
    expect(Object.values(await engine.permissions(id, [{ action: 'read', resource: 'post' }]))).toEqual([false])
    await expect(engine.getEffectiveRoles(id)).rejects.toThrow('IAM_VALIDATION_FAILED')
    await expect(engine.explain(id, 'read', resource)).rejects.toThrow('IAM_VALIDATION_FAILED')
    expect(errors.map(issuesOf)).toEqual([REFUSED, REFUSED, REFUSED])
    expect(failures).toEqual(['input', 'input', 'input'])
    for (const read of asked) expect(read).not.toHaveBeenCalled()
  })

  // Every driver keeps a U+FEFF past the start, so `b\uFEFFob` is a subject of its own, and holds nothing here.
  it('CONTROL: bob, U+FEFF past the start, U+FFFD and other controls are ids like any other', async () => {
    const { engine, errors } = build()
    expect(await engine.can('bob', 'read', resource)).toBe(true)
    expect(await engine.can('b\uFEFFob', 'read', resource)).toBe(false)
    expect(await engine.can('\uFFFDbob', 'read', resource)).toBe(false)
    expect(await engine.can('bob\u0001', 'read', resource)).toBe(false)
    expect(errors).toEqual([])
  })
})
