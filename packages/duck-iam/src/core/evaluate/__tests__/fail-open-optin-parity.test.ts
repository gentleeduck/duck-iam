import { describe, expect, it } from 'vitest'
import {
  hasIamErrorCode,
  IamEngine,
  type IamError,
  iamEvaluate,
  iamEvaluatePolicy,
  iamEvaluatePolicyFast,
  metaOf,
} from '../../..'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { explainEvaluation } from '../../explain'
import type { AccessControl, IamRequest } from '../../types'

// SECURITY: the `allowFailOpen` gate belongs on every public evaluator entry point or none; these tests pin the three
// evaluators, `explainEvaluation` and the engine together so a future export cannot skip it.
const REQUEST: IamRequest.IAccessRequest = {
  action: 'read',
  environment: {},
  resource: { attributes: {}, type: 'post' },
  subject: { attributes: {}, id: 'u1', roles: [] },
}

/** Not applicable to REQUEST, so the decision falls to `defaultEffect`. */
const POLICY: AccessControl.IPolicy = {
  algorithm: 'deny-overrides',
  id: 'p1',
  name: 'P',
  rules: [
    { actions: ['write'], conditions: { all: [] }, effect: 'allow', id: 'r1', priority: 1, resources: ['other'] },
  ],
}

function throws(fn: () => unknown): unknown {
  try {
    fn()
    throw new Error('expected fn to throw')
  } catch (err) {
    return err
  }
}

function isFootgun(fn: () => unknown): boolean {
  return hasIamErrorCode(throws(fn), 'IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED')
}

describe('fail-open opt-in is required by every public evaluator entry point', () => {
  it('iamEvaluate refuses defaultEffect "allow" without the opt-in', () => {
    expect(isFootgun(() => iamEvaluate([POLICY], REQUEST, 'allow'))).toBe(true)
  })

  it('iamEvaluatePolicy refuses defaultEffect "allow" without the opt-in', () => {
    expect(isFootgun(() => iamEvaluatePolicy(POLICY, REQUEST, 'allow'))).toBe(true)
  })

  it('iamEvaluatePolicyFast refuses defaultEffect "allow" without the opt-in', () => {
    expect(isFootgun(() => iamEvaluatePolicyFast(POLICY, REQUEST, 'allow'))).toBe(true)
  })

  it('the single-policy route cannot answer allow for a non-applicable policy without opting in', () => {
    // Ungated, this answers `{ allowed: true, applicable: false }` straight off the package root.
    expect(isFootgun(() => iamEvaluatePolicy(POLICY, REQUEST, 'allow'))).toBe(true)
  })

  it('the opt-in still works on every entry point', () => {
    expect(iamEvaluate([POLICY], REQUEST, 'allow', 'and', undefined, undefined, undefined, true).allowed).toBe(true)
    expect(iamEvaluatePolicy(POLICY, REQUEST, 'allow', undefined, undefined, true).allowed).toBe(true)
    expect(iamEvaluatePolicyFast(POLICY, REQUEST, 'allow', undefined, undefined, undefined, true)).not.toBe(false)
  })

  it('defaultEffect "deny" needs no opt-in anywhere', () => {
    expect(() => iamEvaluate([POLICY], REQUEST, 'deny')).not.toThrow()
    expect(() => iamEvaluatePolicy(POLICY, REQUEST, 'deny')).not.toThrow()
    expect(() => iamEvaluatePolicyFast(POLICY, REQUEST, 'deny')).not.toThrow()
    expect(iamEvaluatePolicy(POLICY, REQUEST, 'deny').allowed).toBe(false)
  })

  it('omitting defaultEffect defaults to deny and is never a footgun', () => {
    expect(iamEvaluatePolicy(POLICY, REQUEST).allowed).toBe(false)
    expect(iamEvaluate([POLICY], REQUEST).allowed).toBe(false)
  })
})

// The opt-in is a boolean. Read as truthy, the text 'false' from an env var or a form field turned on the widest allow.
describe('the fail-open opt-in is the boolean true, and nothing else', () => {
  const SUBJECT_INFO = { originalRoles: [], scopedRolesApplied: [], subjectId: 'u1' }
  const entryPoints: [string, (defaultEffect: unknown, allowFailOpen: unknown) => unknown][] = [
    [
      'iamEvaluate',
      (d, a) => iamEvaluate([POLICY], REQUEST, d as never, 'and', undefined, undefined, undefined, a as never),
    ],
    ['iamEvaluatePolicy', (d, a) => iamEvaluatePolicy(POLICY, REQUEST, d as never, undefined, undefined, a as never)],
    [
      'iamEvaluatePolicyFast',
      (d, a) => iamEvaluatePolicyFast(POLICY, REQUEST, d as never, undefined, undefined, undefined, a as never),
    ],
    ['explainEvaluation', (d, a) => explainEvaluation([POLICY], REQUEST, d as never, SUBJECT_INFO, 'and', a as never)],
    [
      'IamEngine',
      (d, a) =>
        new IamEngine({ adapter: new IamMemoryAdapter(), allowFailOpen: a as never, defaultEffect: d as never }),
    ],
  ]

  it.each(entryPoints)('%s refuses an opt-in that is no boolean', (_, call) => {
    for (const given of ['false', 'true', 1, 0, {}]) {
      const err = throws(() => call('allow', given))
      expect(hasIamErrorCode(err, 'IAM_ENGINE_INVALID_CONFIG')).toBe(true)
      expect(metaOf(err as IamError<'IAM_ENGINE_INVALID_CONFIG'>, 'IAM_ENGINE_INVALID_CONFIG').field).toBe(
        'allowFailOpen',
      )
      expect(
        hasIamErrorCode(
          throws(() => call('deny', given)),
          'IAM_ENGINE_INVALID_CONFIG',
        ),
      ).toBe(true)
    }
  })

  it.each(entryPoints)('%s refuses a defaultEffect other than allow or deny', (_, call) => {
    for (const given of ['Allow', 'permit', 'DENY']) {
      const err = throws(() => call(given, true))
      expect(hasIamErrorCode(err, 'IAM_ENGINE_INVALID_CONFIG')).toBe(true)
      expect(metaOf(err as IamError<'IAM_ENGINE_INVALID_CONFIG'>, 'IAM_ENGINE_INVALID_CONFIG').field).toBe(
        'defaultEffect',
      )
    }
  })

  it.each(entryPoints)('%s refuses defaultEffect allow without the opt-in, and takes it with true', (_, call) => {
    expect(isFootgun(() => call('allow', undefined))).toBe(true)
    expect(isFootgun(() => call('allow', false))).toBe(true)
    expect(() => call('allow', true)).not.toThrow()
    expect(() => call('deny', undefined)).not.toThrow()
  })
})
