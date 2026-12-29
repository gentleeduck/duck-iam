import { describe, expect, it, vi } from 'vitest'
import { hasIamErrorCode, IamEngine, iamEvaluate, iamEvaluatePolicy, iamEvaluatePolicyFast } from '../../..'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { explainEvaluation } from '../../explain'
import type { AccessControl, IamRequest } from '../../types'
import { MAX_REQUEST_TEXT_LENGTH } from '../evaluate.libs'

// SECURITY: the public evaluators answer as the engine does for the same request and policy. They did not for two
// inputs: the reserved refusal token, which the engine denies before any policy, and a request with no clock, which
// the engine gives one before a deny on `environment.now` reads it.

const SUBJECT = { attributes: {}, id: 'u1', roles: ['viewer'] }
const SUBJECT_INFO = { originalRoles: ['viewer'], scopedRolesApplied: [], subjectId: 'u1' }

function request(fields: Partial<IamRequest.IAccessRequest> = {}): IamRequest.IAccessRequest {
  return { action: 'read', resource: { attributes: {}, type: 'post' }, subject: SUBJECT, ...fields }
}

function policy(rules: AccessControl.IRule[]): AccessControl.IPolicy {
  return { algorithm: 'deny-overrides', id: 'p1', name: 'P', rules }
}

const ALLOW_ALL: AccessControl.IRule = {
  actions: ['*'],
  conditions: { all: [] },
  effect: 'allow',
  id: 'allow-all',
  priority: 1,
  resources: ['*'],
}

async function engineDecision(p: AccessControl.IPolicy, req: IamRequest.IAccessRequest) {
  const engine = new IamEngine({ adapter: new IamMemoryAdapter({ policies: [p] }), mode: 'development' })
  const decision = await engine.authorize({ ...req, subject: { ...req.subject } })
  return { allowed: decision.allowed, effect: decision.effect, failure: decision.failure, reason: decision.reason }
}

function shapeOf(decision: AccessControl.IDecision) {
  return { allowed: decision.allowed, effect: decision.effect, failure: decision.failure, reason: decision.reason }
}

describe('the public evaluators deny the reserved refusal token, as the engine does', () => {
  const p = policy([ALLOW_ALL])

  it.each([
    ['an action', request({ action: 'unknown' })],
    ['a resource type', request({ resource: { attributes: {}, type: 'unknown' } })],
  ])('named as %s, which a wildcard grant matches', async (_, req) => {
    const expected = await engineDecision(p, req)
    expect(expected).toMatchObject({ allowed: false, effect: 'deny', failure: 'input' })
    expect(shapeOf(iamEvaluate([p], req))).toEqual(expected)
    expect(shapeOf(iamEvaluatePolicy(p, req))).toEqual(expected)
    expect(iamEvaluatePolicyFast(p, req)).toBe(false)
  })
})

describe('the public evaluators refuse a policy that holds text that is not well-formed, as the engine does', () => {
  it.each([
    ['a target role', { ...policy([ALLOW_ALL]), targets: { roles: ['viewer\uD800'] } }],
    [
      'a condition value',
      policy([
        ALLOW_ALL,
        {
          ...ALLOW_ALL,
          conditions: { all: [{ field: 'subject.id', operator: 'eq', value: 'u\uD800' }] },
          effect: 'deny',
          id: 'd',
        },
      ]),
    ],
  ])('in %s', async (_, p) => {
    const refused = (fn: () => unknown) => {
      try {
        fn()
        return false
      } catch (err) {
        return hasIamErrorCode(err, 'IAM_POLICY_COMPILE_FAILED')
      }
    }
    expect(refused(() => iamEvaluate([p], request()))).toBe(true)
    expect(refused(() => iamEvaluatePolicy(p, request()))).toBe(true)
    expect(refused(() => iamEvaluatePolicyFast(p, request()))).toBe(true)
    expect(refused(() => explainEvaluation([p], request(), 'deny', SUBJECT_INFO))).toBe(true)
  })

  it('also once the rules were read and one of them was swapped for one that holds such text', () => {
    const rules = [ALLOW_ALL]
    const p = policy(rules)
    expect(iamEvaluatePolicyFast(p, request())).toBe(true)
    rules[0] = { ...ALLOW_ALL, conditions: { all: [{ field: 'subject.id', operator: 'neq', value: 'u\uD800' }] } }
    expect(() => iamEvaluatePolicyFast(p, request())).toThrow()
  })
})

describe('the public evaluators give a request with no clock the current time, as the engine does', () => {
  // A deny on the clock in the field form: with no `now`, the field read nothing and the deny was skipped.
  const p = policy([
    ALLOW_ALL,
    {
      ...ALLOW_ALL,
      conditions: { all: [{ field: 'environment.now', operator: 'after', value: '2000-01-01T00:00:00.000Z' }] },
      effect: 'deny',
      id: 'after-2000',
    },
  ])

  it.each([
    ['no environment', request()],
    ['an environment with no now', request({ environment: {} })],
    ['a now of null', request({ environment: { now: null as never } })],
  ])('with %s', async (_, req) => {
    expect((await engineDecision(p, req)).allowed).toBe(false)
    expect(iamEvaluate([p], req).allowed).toBe(false)
    expect(iamEvaluatePolicy(p, req).allowed).toBe(false)
    expect(iamEvaluatePolicyFast(p, req)).toBe(false)
    expect(explainEvaluation([p], req, 'deny', SUBJECT_INFO).decision.allowed).toBe(false)
  })

  it('keeps a now that is given, so a caller can pin the clock', async () => {
    const req = request({ environment: { now: Date.parse('1999-01-01T00:00:00.000Z') } })
    expect((await engineDecision(p, req)).allowed).toBe(true)
    expect(iamEvaluate([p], req).allowed).toBe(true)
    expect(iamEvaluatePolicyFast(p, req)).toBe(true)
  })
})

// A condition reads an attribute by its key. A promise, a Map, a Set, a list, text or a function holds no such key, so
// a deny on one was skipped while an allow on the type still applied.
describe('the engine and the public evaluators refuse a bag of attributes that is no object', () => {
  const denyOn = (field: string) =>
    policy([
      ALLOW_ALL,
      { ...ALLOW_ALL, conditions: { all: [{ field, operator: 'eq', value: true }] }, effect: 'deny', id: 'locked' },
    ])
  const BAGS: [string, () => unknown][] = [
    ['a promise', () => Promise.resolve({ locked: true })],
    ['a Map', () => new Map([['locked', true]])],
    ['a Set', () => new Set(['locked'])],
    ['a list', () => [true]],
    ['text', () => 'locked'],
    ['a function', () => Object.assign(() => true, { locked: true })],
  ]
  const PLACES: [string, string, (bag: unknown) => IamRequest.IAccessRequest][] = [
    [
      'resource.attributes',
      'resource.attributes.locked',
      (bag) => request({ resource: { attributes: bag as never, type: 'post' } }),
    ],
    ['environment', 'environment.locked', (bag) => request({ environment: bag as never })],
    [
      'subject.attributes',
      'subject.attributes.locked',
      (bag) => request({ subject: { ...SUBJECT, attributes: bag as never } }),
    ],
  ]
  const CASES = PLACES.flatMap(([place, field, make]) =>
    BAGS.map(([what, bag]) => [place, what, field, make, bag] as const),
  )

  it.each(CASES)('`%s` as %s', async (place, _, field, make, bag) => {
    const p = denyOn(field)
    const refused = (fn: () => unknown) => {
      try {
        fn()
        return undefined
      } catch (err) {
        return hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') ? err.meta : err
      }
    }
    const expected = { issues: [expect.stringContaining(`\`${place}\``)], kind: 'request' }
    expect(refused(() => iamEvaluate([p], make(bag())))).toEqual(expected)
    expect(refused(() => iamEvaluatePolicy(p, make(bag())))).toEqual(expected)
    expect(refused(() => iamEvaluatePolicyFast(p, make(bag())))).toEqual(expected)
    expect(refused(() => explainEvaluation([p], make(bag()), 'deny', SUBJECT_INFO))).toEqual(expected)
    if (place !== 'subject.attributes') expect((await engineDecision(p, make(bag()))).allowed).toBe(false)
  })

  it('takes an instance of a class, and null or no bag as none', async () => {
    class Bag {
      locked = true
    }
    const p = denyOn('resource.attributes.locked')
    const req = request({ resource: { attributes: new Bag() as never, type: 'post' } })
    expect(iamEvaluate([p], req).allowed).toBe(false)
    expect((await engineDecision(p, req)).allowed).toBe(false)
    for (const none of [null, undefined]) {
      expect(iamEvaluate([p], request({ environment: none as never })).allowed).toBe(true)
      expect(iamEvaluate([p], request({ resource: { attributes: none as never, type: 'post' } })).allowed).toBe(true)
    }
  })

  // A thenable class holds its then() on the prototype, where an own-property test does not look.
  it('refuses an instance of a class that defines then(), as it is a promise to await', () => {
    class Lazy {
      locked = true
      // biome-ignore lint/suspicious/noThenProperty: the thenable under test
      then(resolve: (value: unknown) => void) {
        resolve({ locked: true })
      }
    }
    const p = denyOn('resource.attributes.locked')
    const req = request({ resource: { attributes: new Lazy() as never, type: 'post' } })
    expect(() => iamEvaluate([p], req)).toThrow(/IAM_VALIDATION_FAILED/)
  })

  it('runs no getter for then, at any level of the prototype chain', () => {
    let reads = 0
    const base = Object.defineProperty({}, 'then', {
      get() {
        reads++
        return undefined
      },
    })
    const bag = Object.assign(Object.create(base), { locked: true })
    expect(
      iamEvaluate([denyOn('resource.attributes.locked')], request({ resource: { attributes: bag, type: 'post' } }))
        .allowed,
    ).toBe(false)
    expect(reads).toBe(0)
  })

  const SUBJECTS: [string, () => unknown][] = [
    ['null', () => null],
    ['text', () => 'u1'],
    ['a number', () => 5],
    ['a list', () => [SUBJECT]],
    ['a promise', () => Promise.resolve(SUBJECT)],
    ['a Map', () => new Map(Object.entries(SUBJECT))],
    ['a Set', () => new Set(['u1'])],
  ]

  it.each(SUBJECTS)('refuses a subject that is %s, in the public evaluators', (_, subject) => {
    const req = request({ subject: subject() as never })
    expect(() => iamEvaluate([policy([ALLOW_ALL])], req)).toThrow(/IAM_VALIDATION_FAILED/)
    expect(() => iamEvaluatePolicyFast(policy([ALLOW_ALL]), req)).toThrow(/IAM_VALIDATION_FAILED/)
  })

  it.each(SUBJECTS)('refuses a subject that is %s, in engine.authorize()', async (_, subject) => {
    for (const mode of ['production', 'development'] as const) {
      const errors: unknown[] = []
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({ policies: [policy([ALLOW_ALL])] }),
        hooks: { onError: (err) => void errors.push(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') ? err.meta : err) },
        mode,
      })
      const result = await engine.authorize(request({ subject: subject() as never }))
      expect(typeof result === 'boolean' ? result : result.allowed).toBe(false)
      expect(errors).toEqual([{ issues: [expect.stringContaining('`subject`')], kind: 'request' }])
    }
  })
})

// A misspelled targets key, or a list of null, was read as no targets, so a policy meant for admins applied to
// everyone. Refused at load it would deny every check, so such a policy is Indeterminate where it is about the request.
describe('a policy whose targets cannot be read grants nothing, in every evaluator', () => {
  const unreadable: [string, AccessControl.IPolicy['targets']][] = [
    ['a misspelled key', { role: ['admin'] } as never],
    ['roles: null', { roles: null } as never],
    ['a misspelled key beside a known one', { actions: ['read'], rolez: ['admin'] } as never],
  ]
  const ENGINES = [
    ['production', { mode: 'production' }],
    ['development', { mode: 'development' }],
    ['first-applicable', { mode: 'development', policyCombine: 'first-applicable' }],
  ] as const

  it.each(unreadable)('with %s', async (_, targets) => {
    const p: AccessControl.IPolicy = { ...policy([ALLOW_ALL]), targets }
    const req = request()
    for (const [, config] of ENGINES) {
      const reported: unknown[] = []
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({ policies: [p] }),
        hooks: { onPolicyError: (err) => void reported.push((err as { code?: unknown }).code) },
        ...config,
      })
      const result = await engine.authorize(req)
      expect(typeof result === 'boolean' ? result : result.allowed).toBe(false)
      expect(reported).toContain('IAM_EVALUATE_POLICY_TARGETS_UNREADABLE')
    }
    expect(iamEvaluate([p], req).allowed).toBe(false)
    const thrown = (fn: () => unknown) => {
      try {
        fn()
        return undefined
      } catch (err) {
        return (err as { code?: unknown }).code
      }
    }
    expect(thrown(() => iamEvaluatePolicy(p, req))).toBe('IAM_EVALUATE_POLICY_TARGETS_UNREADABLE')
    expect(thrown(() => iamEvaluatePolicyFast(p, req))).toBe('IAM_EVALUATE_POLICY_TARGETS_UNREADABLE')
    const explained = explainEvaluation([p], req, 'deny', SUBJECT_INFO)
    expect(explained.decision.allowed).toBe(false)
    expect(explained.policies[0]?.reason).toContain('targets')
  })

  it('is still NotApplicable where a target it can read does not match, and the store still loads', async () => {
    const p: AccessControl.IPolicy = {
      ...policy([ALLOW_ALL]),
      id: 'odd',
      targets: { actions: ['write'], role: ['x'] } as never,
    }
    const other: AccessControl.IPolicy = { ...policy([ALLOW_ALL]), id: 'other' }
    expect(iamEvaluatePolicyFast(p, request())).toBe(null)
    expect(iamEvaluatePolicy(p, request()).applicable).toBe(false)
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ policies: [p, other] }) })
    expect(await engine.authorize(request())).toBe(true)
  })

  it('still denies by its deny rule', async () => {
    const p: AccessControl.IPolicy = {
      ...policy([{ ...ALLOW_ALL, effect: 'deny', id: 'deny-all' }]),
      id: 'ban',
      targets: { rolez: ['banned'] } as never,
    }
    const other: AccessControl.IPolicy = { ...policy([ALLOW_ALL]), id: 'other' }
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ policies: [p, other] }) })
    expect(await engine.authorize(request())).toBe(false)
    expect(iamEvaluate([p, other], request()).allowed).toBe(false)
  })
})

// The engine refuses an unknown `policyCombine` at construction. Read by `iamEvaluate` and `explainEvaluation`, it fell
// to first-applicable, where an allow-all ahead of a deny decided.
describe('iamEvaluate and explainEvaluation refuse a combine that is none of the three', () => {
  const lock = policy([{ ...ALLOW_ALL, effect: 'deny', id: 'deny-all' }])
  const open = { ...policy([ALLOW_ALL]), id: 'open' }
  const code = (fn: () => unknown) => {
    try {
      fn()
      return undefined
    } catch (err) {
      return hasIamErrorCode(err, 'IAM_ENGINE_INVALID_CONFIG') ? err.meta : err
    }
  }

  it.each([['and '], ['AND'], ['deny-overrides'], [null], [7]])('%j', (combine) => {
    const expected = expect.objectContaining({ field: 'combine' })
    expect(code(() => iamEvaluate([open, lock], request(), 'deny', combine as never))).toEqual(expected)
    expect(code(() => explainEvaluation([open, lock], request(), 'deny', SUBJECT_INFO, combine as never))).toEqual(
      expected,
    )
  })

  it('reads each of the three, and a combine left out as and', () => {
    expect(iamEvaluate([open, lock], request()).allowed).toBe(false)
    expect(iamEvaluate([open, lock], request(), 'deny', undefined).allowed).toBe(false)
    expect(iamEvaluate([open, lock], request(), 'deny', 'allow-overrides').allowed).toBe(true)
    expect(iamEvaluate([open, lock], request(), 'deny', 'first-applicable').allowed).toBe(true)
    expect(explainEvaluation([open, lock], request(), 'deny', SUBJECT_INFO, undefined).decision.allowed).toBe(false)
  })
})

describe('the public evaluators refuse a request with no resource as a request they cannot read', () => {
  it.each([
    ['missing', undefined],
    ['null', null],
    ['text', 'post'],
  ])('%s', (_, resource) => {
    const req = { ...request(), resource } as never
    const meta = (fn: () => unknown) => {
      try {
        fn()
        return undefined
      } catch (err) {
        return hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') ? err.meta : err
      }
    }
    const expected = { issues: [expect.stringContaining('`resource`')], kind: 'request' }
    expect(meta(() => iamEvaluate([policy([ALLOW_ALL])], req))).toEqual(expected)
    expect(meta(() => iamEvaluatePolicy(policy([ALLOW_ALL]), req))).toEqual(expected)
    expect(meta(() => iamEvaluatePolicyFast(policy([ALLOW_ALL]), req))).toEqual(expected)
    expect(meta(() => explainEvaluation([policy([ALLOW_ALL])], req, 'deny', SUBJECT_INFO))).toEqual(expected)
  })
})

describe('the public evaluators refuse a scope or resource id past 1,024 characters', () => {
  const LONG = 'x'.repeat(MAX_REQUEST_TEXT_LENGTH + 1)
  const meta = (fn: () => unknown) => {
    try {
      fn()
      return undefined
    } catch (err) {
      return hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') ? err.meta : err
    }
  }

  it.each([
    ['scope', request({ scope: LONG })],
    ['resource.id', request({ resource: { attributes: {}, id: LONG, type: 'post' } })],
  ])('`%s`', (field, req) => {
    const expected = { issues: [expect.stringContaining(`\`${field}\``)], kind: 'request' }
    expect(meta(() => iamEvaluate([policy([ALLOW_ALL])], req))).toEqual(expected)
    expect(meta(() => iamEvaluatePolicyFast(policy([ALLOW_ALL]), req))).toEqual(expected)
  })

  it('takes 1,024 characters', () => {
    const at = 'x'.repeat(MAX_REQUEST_TEXT_LENGTH)
    const req = request({ resource: { attributes: {}, id: at, type: 'post' }, scope: at })
    expect(iamEvaluate([policy([ALLOW_ALL])], req).allowed).toBe(true)
  })
})

describe('the public evaluators time a decision where the runtime has no performance global', () => {
  // Next 14.0 to 14.1.2 runs middleware with no `performance`, so the modules are loaded without one.
  it('still decides, and still denies by a deny', async () => {
    vi.stubGlobal('performance', undefined)
    vi.resetModules()
    try {
      const fresh = await import('../evaluate.public')
      const explain = await import('../../explain')
      const lock = policy([ALLOW_ALL, { ...ALLOW_ALL, effect: 'deny', id: 'deny-all' }])
      expect(fresh.iamEvaluate([lock], request()).allowed).toBe(false)
      expect(fresh.iamEvaluatePolicy(policy([ALLOW_ALL]), request()).allowed).toBe(true)
      expect(explain.explainEvaluation([lock], request(), 'deny', SUBJECT_INFO).decision.allowed).toBe(false)
    } finally {
      vi.unstubAllGlobals()
    }
  })
})
