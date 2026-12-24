import { describe, expect, it } from 'vitest'
import { hasIamErrorCode, IamEngine, iamEvaluate, iamEvaluatePolicy, iamEvaluatePolicyFast } from '../../..'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { explainEvaluation } from '../../explain'
import type { AccessControl, IamRequest } from '../../types'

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
