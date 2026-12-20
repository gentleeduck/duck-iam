import { describe, expect, it } from 'vitest'
import type { AccessControl, IamRequest } from '../core/types'
import * as Iam from '../index'

// SECURITY: the public evaluator must refuse `defaultEffect: 'allow'` without the opt-in, as `IamEngine` does.
const req: IamRequest.IAccessRequest = {
  action: 'read',
  environment: {},
  resource: { attributes: {}, type: 'post' },
  subject: { attributes: {}, id: 'u1', roles: [] },
}

function footgunError(fn: () => unknown): unknown {
  try {
    fn()
    throw new Error('expected fn to throw')
  } catch (err) {
    return err
  }
}

describe('the evaluator applies the same fail-open opt-in as the engine', () => {
  it('iamEvaluate throws on defaultEffect allow without the opt-in', () => {
    expect(
      Iam.hasIamErrorCode(
        footgunError(() => Iam.iamEvaluate([], req, 'allow')),
        'IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED',
      ),
    ).toBe(true)
  })

  it('allows the fail-open evaluation once intent is confirmed', () => {
    expect(Iam.iamEvaluate([], req, 'allow', 'and', undefined, undefined, undefined, true).allowed).toBe(true)
  })

  // Controls: the default effect is the only thing gated, and the wrappers must
  // still evaluate rather than merely guard.
  it('leaves defaultEffect deny untouched', () => {
    expect(Iam.iamEvaluate([], req, 'deny').allowed).toBe(false)
  })

  it('still reaches a real verdict through the wrappers', () => {
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'p1',
      name: 'p1',
      rules: [
        { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'r1', priority: 1, resources: ['post'] },
      ],
    }
    expect(Iam.iamEvaluate([policy], req, 'deny').allowed).toBe(true)
  })
})

describe('public surface: the evaluator is exported under prefixed names only', () => {
  for (const name of ['evaluate', 'evaluatePolicy', 'evaluatePolicyFast', 'indexPolicy']) {
    it(`does not export \`${name}\``, () => {
      expect(Object.hasOwn(Iam, name)).toBe(false)
    })
  }

  it('exports the prefixed replacements', () => {
    for (const name of ['iamEvaluate', 'iamEvaluatePolicy', 'iamEvaluatePolicyFast', 'iamIndexPolicy']) {
      expect(Object.hasOwn(Iam, name)).toBe(true)
    }
  })
})
