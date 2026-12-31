import { runInNewContext } from 'node:vm'
import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { definePolicy } from '../../../core/builder/policy'
import { defineRole } from '../../../core/builder/role'
import { defineRule } from '../../../core/builder/rule'
import { IamEngine, type IamEngineTypes } from '../../../core/engine'
import {
  IAM_UNKNOWN_ACTION,
  IAM_UNKNOWN_RESOURCE,
  type IamAdminActor,
  type IamAdminAuthzAnswer,
  iamActionForMethod,
  iamDefaultCsrfCheck,
  iamDefaultResource,
  iamIsNameableActor,
  iamPathIsAmbiguous,
  iamRunAdminAuthz,
} from '../index'

// Pins the HTTP boundary where request strings become `(action, resource)`: the mapping must never name a different
// object than the router serves, and every refusal on this path must actually refuse.

// SECURITY: `'*'` matches every string, so the sentinels must still be refused under an ordinary wildcard admin rule.
describe('the unknown-action and unknown-resource sentinels are real refusals', () => {
  async function wildcardEngine() {
    const adapter = new IamMemoryAdapter<string, string, string, string>()
    await adapter.saveRole(defineRole<'admin', string, string>('admin').name('Admin').grant('*', '*').build())
    await adapter.assignRole('u1', 'admin')
    await adapter.savePolicy(
      definePolicy<string, string>('wild')
        .name('Wildcard')
        .addRule(defineRule<string, string>('anything').allow().on('*').of('*').build())
        .build(),
    )
    return new IamEngine({ adapter, cacheTTL: 0 })
  }

  it('denies the unknown resource even against a wildcard rule', async () => {
    const engine = await wildcardEngine()
    expect(await engine.can('u1', 'read', { type: IAM_UNKNOWN_RESOURCE, attributes: {} })).toBe(false)
  })

  it('denies the unknown action even against a wildcard rule', async () => {
    const engine = await wildcardEngine()
    expect(await engine.can('u1', IAM_UNKNOWN_ACTION, { type: 'doc', attributes: {} })).toBe(false)
  })

  it('denies a traversal path that the ambiguity guard refused to resolve', async () => {
    const engine = await wildcardEngine()
    const resource = iamDefaultResource('/posts/../admin/secret')
    expect(resource.type).toBe(IAM_UNKNOWN_RESOURCE)
    expect(await engine.can('u1', iamActionForMethod('GET'), resource)).toBe(false)
  })

  it('still allows an ordinary path, so the refusal is not a blanket deny', async () => {
    const engine = await wildcardEngine()
    expect(await engine.can('u1', iamActionForMethod('GET'), iamDefaultResource('/posts/1'))).toBe(true)
  })
})

// INFO: the WHATWG URL parser turns `\` into `/` before resolving dot segments, so
// `new URL('http://x/posts\\..\\admin').pathname` is `/admin`.
describe('a literal backslash is as ambiguous as its encoded twin', () => {
  it.each([['/posts\\..\\admin'], ['/posts\\admin'], ['/a/..\\admin'], ['/a\\b']])('refuses to resolve %s', (raw) => {
    expect(iamPathIsAmbiguous(raw)).toBe(true)
    expect(iamDefaultResource(raw).type).toBe(IAM_UNKNOWN_RESOURCE)
  })

  it('agrees with the encoded form it already refused', () => {
    expect(iamPathIsAmbiguous('/posts%5C..%5Cadmin')).toBe(iamPathIsAmbiguous('/posts\\..\\admin'))
  })

  it('leaves a legitimate path alone', () => {
    expect(iamPathIsAmbiguous('/posts/hello%20world')).toBe(false)
    expect(iamDefaultResource('/posts/1').type).toBe('posts')
  })
})

// SECURITY: header names are case-insensitive, and a missed header reads as "non-browser caller" and is allowed.
describe('the default CSRF check reads the header whatever its case', () => {
  it.each([['sec-fetch-site'], ['Sec-Fetch-Site'], ['SEC-FETCH-SITE'], ['sec-Fetch-Site']])(
    'rejects cross-site sent as %s',
    (name) => {
      expect(iamDefaultCsrfCheck({ headers: { [name]: 'cross-site' }, method: 'GET' })).toBe(false)
    },
  )

  it.each([['sec-fetch-site'], ['Sec-Fetch-Site']])('allows same-origin sent as %s', (name) => {
    expect(iamDefaultCsrfCheck({ headers: { [name]: 'same-origin' }, method: 'GET' })).toBe(true)
  })

  it('still allows a caller that sends no such header at all', () => {
    expect(iamDefaultCsrfCheck({ headers: {}, method: 'GET' })).toBe(true)
    expect(iamDefaultCsrfCheck({ headers: { 'content-type': 'application/json' }, method: 'POST' })).toBe(true)
  })

  it('reads a fetch-style Headers object, which is already case-insensitive', () => {
    const req = (site: string) => ({ headers: new Headers({ 'Sec-Fetch-Site': site }), method: 'GET' })
    expect(iamDefaultCsrfCheck(req('cross-site'))).toBe(false)
    expect(iamDefaultCsrfCheck(req('same-origin'))).toBe(true)
  })

  it('reads a hono-style header accessor', () => {
    const c = { req: { header: (n: string) => (n === 'sec-fetch-site' ? 'cross-site' : undefined) } }
    expect(iamDefaultCsrfCheck(c)).toBe(false)
  })
})

// SECURITY: a throwing `authorize` or `csrfCheck` is a refusal, not left to the framework adapter's outer catch.
describe('the admin gate answers for both of its phases', () => {
  it('treats a throwing CSRF predicate as forbidden rather than letting it escape', async () => {
    const result = await iamRunAdminAuthz(
      {},
      () => {
        throw new Error('header store unavailable')
      },
      () => 'admin-1',
    )
    expect(result.phase).toBe('forbidden')
  })

  it('does not call authorize when the CSRF predicate throws', async () => {
    let authorizeCalls = 0
    await iamRunAdminAuthz(
      {},
      () => {
        throw new Error('nope')
      },
      () => {
        authorizeCalls += 1
        return 'admin-1'
      },
    )
    expect(authorizeCalls).toBe(0)
  })

  it('still reports a throwing authorize as an error, not a refusal', async () => {
    const result = await iamRunAdminAuthz({}, null, () => {
      throw new Error('idp down')
    })
    expect(result.phase).toBe('error')
  })
})

/** An `authorize` returning a value the type excludes, as an untyped JavaScript caller still can. */
const returning =
  (actor: unknown): (() => IamAdminAuthzAnswer) =>
  () =>
    actor as IamAdminAuthzAnswer

/** The decision a development engine's `check()` answers, which is an object whether it allows or denies. */
const decision = (allowed: boolean) => ({
  allowed,
  duration: 0,
  effect: allowed ? 'allow' : 'deny',
  reason: 'r',
  timestamp: 0,
})

// `true` is the documented boolean shape and still authorizes, but it names no one, so it is not audited as the actor.
describe('the admin gate records an actor only when it has one', () => {
  it('still authorizes when authorize returns true', async () => {
    const result = await iamRunAdminAuthz({}, null, returning(true))
    expect(result.phase).toBe('ok')
  })

  it('does not record true as the actor', async () => {
    const result = await iamRunAdminAuthz({}, null, returning(true))
    expect(result.phase).toBe('ok')
    if (result.phase === 'ok') expect(result.actor).toBeUndefined()
  })

  it.each([[false], [0], [''], [null], [undefined], [Number.NaN]])(
    'still reports %s as unauthorized',
    async (actor) => {
      const result = await iamRunAdminAuthz({}, null, returning(actor))
      expect(result.phase).toBe('unauthorized')
    },
  )

  it.each([[{ id: 'admin-1' }], [{ id: 'admin-1', email: 'a@b.c' }], [{ sub: 'admin-1' }], [{ userId: 'admin-1' }]])(
    'keeps %s, which does name someone',
    async (actor) => {
      const result = await iamRunAdminAuthz({}, null, returning(actor))
      expect(result.phase).toBe('ok')
      if (result.phase === 'ok') expect(result.actor).toEqual(actor)
    },
  )

  it('classifies actors the same way it records them', () => {
    for (const nameable of [{ id: 'a' }, { sub: 'a' }, { userId: 7 }]) expect(iamIsNameableActor(nameable)).toBe(true)
    for (const not of [true, 42, [], '', '  ', 'admin-1', null, undefined, decision(true), decision(false)]) {
      expect(iamIsNameableActor(not)).toBe(false)
    }
    expect(iamIsNameableActor('admin-1', { allowStringActor: true })).toBe(true)
    for (const [, answer] of ANSWERS_THAT_NAME_NO_ONE) expect(iamIsNameableActor(answer)).toBe(false)
  })

  // Control: the refusals below must not lock out an actor of a shape an app may already return.
  it.each([
    ['an object with a numeric id', { id: 42 }],
    ['an object with a boolean flag beside its id', { active: true, id: 'admin-1' }],
    ['an object with no prototype', Object.assign(Object.create(null), { id: 'admin-1' })],
    ['an actor from another realm', runInNewContext("({ id: 'admin-1' })")],
  ])('still admits %s', async (_label, actor) => {
    const result = await iamRunAdminAuthz({}, null, returning(actor))
    expect(result.phase).toBe('ok')
    if (result.phase === 'ok') expect(result.actor).toBe(actor)
  })

  // A class instance names its caller only through `getMutationActor`; see the allowlist below.
  it.each([
    ['a class instance', new User('admin-1')],
    ['a class instance that keeps its id behind a getter', new GetterUser()],
  ])('admits %s that getMutationActor names', async (_label, actor) => {
    const getMutationActor = (a: IamAdminActor) => Reflect.get(Object(a), 'id') as string
    const result = await iamRunAdminAuthz({}, null, returning(actor), { getMutationActor })
    expect(result.phase).toBe('ok')
    if (result.phase === 'ok') expect(result.actor).toBe(actor)
  })
})

/** An app's own user class. */
class User {
  constructor(readonly id: string) {}
}

/** A user class that keeps its id behind a getter. */
class GetterUser {
  readonly #id = 'admin-1'
  get id(): string {
    return this.#id
  }
}

/** The shape `pg` resolves `pool.query` with: a class instance with none of the answer fields. */
class PgResult {
  readonly command = 'SELECT'
  readonly fields: unknown[] = []
  readonly oid = null
  readonly rowCount: number
  constructor(readonly rows: unknown[]) {
    this.rowCount = rows.length
  }
}

// SECURITY: the gate used to tell an answer from an actor by its shape, so anything that matched no refused shape got
// in: a string carrying a claim as text (`'false'`, `'denied'`), a role id, a plain object such as
// `{ error: 'forbidden' }`, and a class instance that holds no one, such as a `pg` result with no rows. It is an
// allowlist now. An answer gets in only when it says who acts: `true`, a plain object with an `id`, `sub` or `userId`,
// an object `getMutationActor` names someone in, or a string when the app opts in with `allowStringActor`. No row the
// store holds can admit or refuse a caller.
describe('the admin gate admits only an answer that says who acts', () => {
  const quiet = () => vi.spyOn(console, 'warn').mockImplementation(() => undefined)

  async function phaseOf(answer: unknown, options?: Parameters<typeof iamRunAdminAuthz>[3]) {
    const warn = quiet()
    try {
      return (await iamRunAdminAuthz({}, null, returning(answer), options)).phase
    } finally {
      warn.mockRestore()
    }
  }

  it.each([
    ['an object whose allowed is false', { allowed: false }],
    ['an empty object', {}],
    ['an object that carries an error', { error: 'forbidden' }],
    ['an object with an empty id', { id: '' }],
    ['an object with a blank id', { id: '   ' }],
    ['an object whose id is a claim as text', { id: 'false' }],
    ['an object whose id is zero', { id: 0 }],
    ['an object whose id is a BigInt zero', { id: 0n }],
    ['an object whose id is not finite', { id: Number.NaN }],
    ['an object whose id is an object', { id: { value: 'admin-1' } }],
    ['an object that names its caller under another field', { name: 'Alice', email: 'a@b.c' }],
    ['an object whose id comes from its prototype only', Object.create({ id: 'admin-1' })],
    ['an object with an id beside an ok field', { id: 'admin-1', ok: false }],
  ])('refuses %s', async (_label, answer) => {
    expect(await phaseOf(answer)).toBe('unauthorized')
    expect(iamIsNameableActor(answer)).toBe(false)
  })

  it('refuses a plain object with an id that the prototype chain would hand it', async () => {
    // A polluted `Object.prototype.id` must not turn `{}` into an actor.
    Object.defineProperty(Object.prototype, 'id', { configurable: true, value: 'admin-1' })
    try {
      expect(await phaseOf({})).toBe('unauthorized')
    } finally {
      Reflect.deleteProperty(Object.prototype, 'id')
    }
  })

  it.each([
    ["'denied'", 'denied'],
    ["'false'", 'false'],
    ["'0'", '0'],
    ['a role id', 'member'],
    ['a role id in another case', 'Member'],
    ['a role id with spaces around it', ' member '],
    ['a subject id', 'admin-1'],
  ])('refuses the bare string %s by default', async (_label, answer) => {
    expect(await phaseOf(answer)).toBe('unauthorized')
    expect(iamIsNameableActor(answer)).toBe(false)
  })

  it.each([['admin-1'], ['1'], ['user_7f3a'], ['alice@example.com']])(
    'admits the string %s when the app opts in with allowStringActor',
    async (answer) => {
      expect(await phaseOf(answer, { allowStringActor: true })).toBe('ok')
    },
  )

  it.each([
    ["'false'", 'false'],
    ["'0'", '0'],
    ["'NaN'", 'NaN'],
    ['a blank string', '  '],
  ])('refuses %s even with allowStringActor', async (_label, answer) => {
    expect(await phaseOf(answer, { allowStringActor: true })).toBe('unauthorized')
  })

  it.each([['true'], [1], ['yes']])(
    'admits a string only when allowStringActor is exactly true, not %s',
    async (on) => {
      expect(await phaseOf('admin-1', { allowStringActor: on as never })).toBe('unauthorized')
    },
  )

  it.each([
    ['an id', { id: 'u1' }],
    ['a numeric id', { id: 42 }],
    // A bigint column reads as a BigInt in Prisma and in Drizzle's bigint mode, and names a row as a number does.
    ['a BigInt id', { id: 42n }],
    ['a BigInt userId', { userId: 9007199254740993n }],
    ['a sub', { sub: 'u1' }],
    ['a userId', { userId: 'u1' }],
    ['a null id beside a sub', { id: null, sub: 'u1' }],
    ['an id and other fields', { active: true, id: 'u1', roles: ['admin'] }],
  ])('admits a plain object with %s', async (_label, answer) => {
    expect(await phaseOf(answer)).toBe('ok')
    expect(iamIsNameableActor(answer)).toBe(true)
  })

  it.each([
    ['a pg result with no rows', new PgResult([])],
    ['a pg result with a row', new PgResult([{ id: 'admin-1' }])],
    ['a Map', new Map([['id', 'admin-1']])],
    ['a Set', new Set(['admin-1'])],
    ['a class instance with an id', new User('admin-1')],
    ['a Date', new Date(0)],
  ])('refuses %s when getMutationActor is not set', async (_label, answer) => {
    expect(await phaseOf(answer)).toBe('unauthorized')
    expect(iamIsNameableActor(answer)).toBe(false)
  })

  describe('with getMutationActor set, it decides for every object', () => {
    const byId = (a: IamAdminActor) => Reflect.get(Object(a), 'id') as string | undefined

    it.each([
      ['a class instance', new User('admin-1')],
      ['a plain object', { id: 'admin-1' }],
    ])('admits %s it names someone in', async (_label, answer) => {
      expect(await phaseOf(answer, { getMutationActor: byId })).toBe('ok')
    })

    it.each([
      ['a pg result with no rows', new PgResult([])],
      ['a plain object with an id it does not read', { sub: 'admin-1' }],
      ['a plain object it names a claim in', { id: 'false' }],
    ])('refuses %s it names no one in', async (_label, answer) => {
      expect(await phaseOf(answer, { getMutationActor: byId })).toBe('unauthorized')
    })

    it('refuses an object it names with a blank string', async () => {
      expect(await phaseOf({ id: 'admin-1' }, { getMutationActor: () => '  ' })).toBe('unauthorized')
    })

    it('awaits an async getMutationActor', async () => {
      const getMutationActor = (async (u: IamAdminActor) => (u as User).id) as unknown as (a: IamAdminActor) => string
      expect(await phaseOf(new User('admin-1'), { getMutationActor })).toBe('ok')
    })

    it('answers a throwing getMutationActor as a server fault', async () => {
      const getMutationActor = () => {
        throw new Error('boom')
      }
      expect(await phaseOf(new User('x'), { getMutationActor })).toBe('error')
    })
  })

  it('still admits true, the explicit yes that names no one', async () => {
    expect(await phaseOf(true)).toBe('ok')
  })
})

/** A Nest `HttpException` extends `Error`, as this stand-in does. */
class UnauthorizedException extends Error {}

/**
 * Objects an `authorize` answers with that say whether, or that fail, and name no one. Each is truthy, so each used to
 * let the caller in, the denying ones included.
 */
const ANSWERS_THAT_NAME_NO_ONE: [string, unknown][] = [
  ['an Error', new Error('not admin')],
  ["an Error subclass, as Nest's UnauthorizedException is", new UnauthorizedException('Unauthorized')],
  ['an Error from another realm', runInNewContext("new Error('not admin')")],
  ['a fetch Response that refuses, as a Hono or Next authorize may answer', Response.json({}, { status: 403 })],
  ['a fetch Response that allows', new Response('ok')],
  ['a result object that failed', { ok: false }],
  ['a result object that succeeded', { success: true }],
  ['an object whose allowed is a string', { allowed: 'false' }],
  [
    'an explain() result',
    { decision: decision(false), policies: [], request: {}, subject: { id: 'alice' }, summary: '' },
  ],
  ['a permissions() map that denies', { 'manage:iam': false, 'read:post': false }],
  ['a permissions() map that allows', { 'manage:iam': true }],
  ['an empty object', {}],
  ['an object of booleans with no prototype', Object.assign(Object.create(null), { admin: false })],
  ['a boxed false', new Boolean(false)],
  ['a boxed number', new Number(1)],
  ['a boxed string', new String('admin-1')],
  ['a boxed false from another realm', runInNewContext('new Boolean(false)')],
]

// SECURITY: any truthy answer used to authorize. A development engine's `check()` answers a decision object, which is
// truthy when it denies, so `authorize: (req) => engine.check(...)` let every caller in. Only `true` or an actor says yes.
describe('the admin gate refuses an answer that is neither true nor an actor', () => {
  it.each([
    ['a decision that denies', decision(false)],
    ['a decision that allows', decision(true)],
    ['a number', 42],
    ['an array', []],
    ['a symbol', Symbol.iterator],
    ['a blank string', '   '],
    ['a function', () => true],
    ...ANSWERS_THAT_NAME_NO_ONE,
  ])('refuses %s', async (_label, answer) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    try {
      expect((await iamRunAdminAuthz({}, null, returning(answer))).phase).toBe('unauthorized')
    } finally {
      warn.mockRestore()
    }
  })

  it.each([['development'], ['production']] as const)("refuses a %s engine's denying check()", async (mode) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    try {
      const engine = new IamEngine({ adapter: new IamMemoryAdapter(), cacheTTL: 0, mode })
      const authorize = () => engine.check('alice', 'manage', { attributes: {}, type: 'iam' }) as IamAdminAuthzAnswer
      expect((await iamRunAdminAuthz({}, null, authorize)).phase).toBe('unauthorized')
    } finally {
      warn.mockRestore()
    }
  })

  it("refuses a development engine's explain(), whether it allows or denies", async () => {
    const adapter = new IamMemoryAdapter({
      assignments: { 'user-1': ['editor'] },
      roles: [{ id: 'editor', name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] }],
    })
    const engine = new IamEngine({ adapter, cacheTTL: 0, mode: 'development' })
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    try {
      for (const subject of ['user-1', 'user-2']) {
        const authorize = () => engine.explain(subject, 'read', { attributes: {}, type: 'post' }) as IamAdminAuthzAnswer
        expect((await iamRunAdminAuthz({}, null, authorize)).phase).toBe('unauthorized')
      }
    } finally {
      warn.mockRestore()
    }
  })

  it.each([['development'], ['production']] as const)("refuses a %s engine's permissions() map", async (mode) => {
    const adapter = new IamMemoryAdapter({
      assignments: { 'user-1': ['editor'] },
      roles: [{ id: 'editor', name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] }],
    })
    const engine = new IamEngine({ adapter, cacheTTL: 0, mode })
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    try {
      for (const subject of ['user-1', 'user-2']) {
        const checks = [{ action: 'read', resource: 'post' }] as const
        const authorize = () => engine.permissions(subject, checks) as IamAdminAuthzAnswer
        expect((await iamRunAdminAuthz({}, null, authorize)).phase).toBe('unauthorized')
      }
    } finally {
      warn.mockRestore()
    }
  })

  it.each([
    ['an object with an `allowed` field, such as a decision', decision(false)],
    ['an object with an `ok` field, such as a fetch Response', Response.json({}, { status: 403 })],
    ['an object with a `success` field', { success: false }],
    ['an object with a `decision` field, such as an explain() result', { decision: decision(false) }],
    ['an object of booleans, such as a permissions() map', { 'read:post': false }],
    ['an empty object', {}],
    ['an Error', new UnauthorizedException('Unauthorized')],
    ['a boxed primitive', new Boolean(false)],
  ])('names the shape it refused: %s', async (shape, answer) => {
    vi.resetModules()
    const fresh = await import('../index')
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    try {
      await fresh.iamRunAdminAuthz({}, null, returning(answer))
      expect(String(warn.mock.calls[0]?.[0])).toContain(`returned ${shape}, which`)
    } finally {
      warn.mockRestore()
    }
  })

  it('warns once, and names the fix', async () => {
    // A fresh module, so the once-per-process latch has not fired in an earlier test.
    vi.resetModules()
    const fresh = await import('../index')
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    try {
      await fresh.iamRunAdminAuthz({}, null, returning(decision(false)))
      await fresh.iamRunAdminAuthz({}, null, returning(42))
      expect(warn).toHaveBeenCalledOnce()
      const message = String(warn.mock.calls[0]?.[0])
      expect(message).toContain('engine.can(')
      expect(message).toContain('.allowed')
    } finally {
      warn.mockRestore()
    }
  })
})

// NOTE: `IAM_METHOD_ACTION_MAP` is a plain object, so `.toUpperCase()` is what keeps lowercase inherited keys like
// `constructor` from returning a function.
describe('the method map cannot be walked into its prototype', () => {
  it.each([['__proto__'], ['constructor'], ['toString'], ['valueOf'], ['hasOwnProperty']])(
    'maps %s to the unknown action',
    (method) => {
      expect(iamActionForMethod(method)).toBe(IAM_UNKNOWN_ACTION)
    },
  )

  it('returns a string for every input, never an inherited value', () => {
    for (const method of ['__proto__', 'constructor', 'GET', 'get', 'PROPFIND', '']) {
      expect(typeof iamActionForMethod(method)).toBe('string')
    }
  })

  it('still maps the real methods', () => {
    expect(iamActionForMethod('get')).toBe('read')
    expect(iamActionForMethod('DELETE')).toBe('delete')
  })
})

// `permissions()` has its own evaluation loop, so the refusal is checked through it and `authorize()` in both modes.
describe('every entry point refuses the reserved token identically', () => {
  async function wildcardAdapter() {
    const adapter = new IamMemoryAdapter<string, string, string, string>()
    await adapter.saveRole(defineRole<'admin', string, string>('admin').name('Admin').grant('*', '*').build())
    await adapter.assignRole('u1', 'admin')
    await adapter.savePolicy(
      definePolicy<string, string>('wild')
        .name('Wildcard')
        .addRule(defineRule<string, string>('anything').allow().on('*').of('*').build())
        .build(),
    )
    return adapter
  }

  it('permissions() denies the reserved resource and action while allowing the rest', async () => {
    const engine = new IamEngine({ adapter: await wildcardAdapter(), cacheTTL: 0 })
    const map = await engine.permissions('u1', [
      { action: 'read', resource: IAM_UNKNOWN_RESOURCE },
      { action: IAM_UNKNOWN_ACTION, resource: 'doc' },
      { action: 'read', resource: 'doc' },
    ])
    const values = Object.entries(map)
    expect(values.filter(([, allowed]) => allowed)).toHaveLength(1)
    expect(Object.values(map)).toEqual([false, false, true])
  })

  it('can() and permissions() agree, which is the invariant', async () => {
    const engine = new IamEngine({ adapter: await wildcardAdapter(), cacheTTL: 0 })
    const checks = [
      { action: 'read', resource: IAM_UNKNOWN_RESOURCE },
      { action: IAM_UNKNOWN_ACTION, resource: 'doc' },
      { action: 'read', resource: 'doc' },
    ] as const
    const batch = Object.values(await engine.permissions('u1', [...checks]))
    const single = await Promise.all(
      checks.map((c) => engine.can('u1', c.action, { type: c.resource, attributes: {} })),
    )
    expect(batch).toEqual(single)
  })

  it('development mode reports the refusal as an input failure, not an evaluation error', async () => {
    const engine = new IamEngine<string, string, string, string, 'development'>({
      adapter: await wildcardAdapter(),
      cacheTTL: 0,
      mode: 'development',
    })
    const decision = await engine.authorize({
      subject: { id: 'u1', roles: ['admin'], attributes: {} },
      action: 'read',
      resource: { type: IAM_UNKNOWN_RESOURCE, attributes: {} },
    })
    expect(decision.allowed).toBe(false)
    expect(decision.effect).toBe('deny')
    expect(decision.failure).toBe('input')
  })

  it('answers a plain false in production, whichever method asks', async () => {
    const engine = new IamEngine({ adapter: await wildcardAdapter(), cacheTTL: 0 })
    for (const [action, type] of [
      ['read', IAM_UNKNOWN_RESOURCE],
      [IAM_UNKNOWN_ACTION, 'doc'],
    ] as const) {
      const resource = { type, attributes: {} }
      // SECURITY: a decision object is truthy, so `if (await engine.check(...))` would let the request in.
      expect(await engine.check('u1', action, resource)).toBe(false)
      expect(
        await engine.authorize({ subject: { id: 'u1', roles: ['admin'], attributes: {} }, action, resource }),
      ).toBe(false)
      expect(await engine.can('u1', action, resource)).toBe(false)
    }
  })

  it.each(['production', 'development'] as const)('is one denial in the metrics of %s', async (mode) => {
    const events: IamEngineTypes.IMetricsEvent[] = []
    const engine = new IamEngine<string, string, string, string, typeof mode>({
      adapter: await wildcardAdapter(),
      defaultEffect: 'allow',
      allowFailOpen: true,
      hooks: { onMetrics: (event) => void events.push(event) },
      mode,
    })
    await engine.can('u1', 'read', { type: IAM_UNKNOWN_RESOURCE, attributes: {} })
    await engine.permissions('u1', [{ action: 'read', resource: IAM_UNKNOWN_RESOURCE }])
    const denial = { action: 'read', allowed: false, failOpen: false, mode, resource: IAM_UNKNOWN_RESOURCE }
    expect(events).toEqual([denial, denial].map((event) => expect.objectContaining(event)))
  })

  it('fires onDeny for the refusal, so it is observable like any other denial', async () => {
    const denials: string[] = []
    const engine = new IamEngine({
      adapter: await wildcardAdapter(),
      cacheTTL: 0,
      hooks: { onDeny: (_req, d) => void denials.push(d.reason ?? '') },
    })
    await engine.can('u1', 'read', { type: IAM_UNKNOWN_RESOURCE, attributes: {} })
    expect(denials).toHaveLength(1)
    expect(denials[0]).toContain('reserved refusal token')
  })
})
