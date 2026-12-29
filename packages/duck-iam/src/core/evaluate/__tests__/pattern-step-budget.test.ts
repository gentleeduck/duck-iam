// A stored policy whose `matches` patterns take too many steps together is read, and refused alone when a check
// reaches it. The patterns of every policy one check reads share the same budget.
import { describe, expect, it, vi } from 'vitest'
import { IamFileAdapter } from '../../../adapters/file'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { compileTable } from '../../engine/compiled/compiled.compile'
import { IamEngine } from '../../engine/engine'
import { hasIamErrorCode } from '../../errors'
import { explainEvaluation } from '../../explain/explain'
import { rolesToPolicy } from '../../rbac/rbac'
import type { AccessControl, IamRequest } from '../../types'
import { parsePolicyRow, validatePolicy } from '../../validate/validate'
import { evaluate, evaluatePolicy } from '../evaluate'
import { iamEvaluatePolicyFast } from '../evaluate.public'

/** Each alone under the step limit of one pattern, two together past it. */
const NEAR_THE_LIMIT = ['foo.*bar.*baz', 'qux.*bar.*baz', 'foo.*qux.*baz']

/**
 * Allows `read` on `post`, and denies a user agent that matches any of `patterns`. Literal names only, so the table
 * would hold it in a cell.
 */
function policyWith(id: string, patterns: readonly string[], action = 'read'): AccessControl.IPolicy {
  return {
    algorithm: 'deny-overrides',
    id,
    name: id,
    rules: [
      { actions: [action], conditions: { all: [] }, effect: 'allow', id: 'allow', priority: 1, resources: ['post'] },
      {
        actions: [action],
        conditions: {
          any: patterns.map((value) => ({ field: 'environment.userAgent', operator: 'matches' as const, value })),
        },
        effect: 'deny',
        id: 'deny-bots',
        priority: 2,
        resources: ['post'],
      },
    ],
    targets: { resources: ['post'] },
  }
}

const OPEN_DOC: AccessControl.IPolicy = {
  algorithm: 'deny-overrides',
  id: 'docs',
  name: 'docs',
  rules: [{ actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'r', priority: 1, resources: ['doc'] }],
  targets: { resources: ['doc'] },
}

function requestOn(type: string): IamRequest.IAccessRequest {
  return {
    action: 'read',
    environment: { userAgent: 'curl' },
    resource: { attributes: {}, type },
    subject: { attributes: {}, id: 'u1', roles: [] },
  }
}

const subjectInfo = { originalRoles: [], scopedRolesApplied: [], subjectId: 'u1' }

describe('a stored policy past the step budget of its patterns', () => {
  const overBudget = policyWith('bots', NEAR_THE_LIMIT.slice(0, 2))

  it('is refused on a save and read from a store', () => {
    expect(validatePolicy(overBudget).issues).toContainEqual(expect.objectContaining({ code: 'LIMIT_EXCEEDED' }))
    expect(parsePolicyRow(overBudget)).toBe(overBudget)
  })

  it('loads from a file store, and denies only where it applies', async () => {
    const store = { policies: { bots: overBudget, docs: OPEN_DOC } }
    const files = new Map([['/store.json', JSON.stringify(store)]])
    const adapter = new IamFileAdapter<string, string, string, string>({
      fs: {
        async mkdir() {},
        async readFile(path: string) {
          return files.get(path) ?? '{}'
        },
        async writeFile(path: string, data: string) {
          files.set(path, data)
        },
      },
      path: '/store.json',
      rootDir: '/',
    })
    expect((await adapter.listPolicies()).map((policy) => policy.id).sort()).toEqual(['bots', 'docs'])

    const onPolicyError = vi.fn()
    const engine = new IamEngine({ adapter, cacheTTL: 0, hooks: { onPolicyError }, mode: 'development' })
    expect((await engine.check('u1', 'read', { attributes: {}, type: 'doc' })).allowed).toBe(true)
    expect((await engine.check('u1', 'read', { attributes: {}, type: 'post' })).allowed).toBe(false)
    expect(onPolicyError.mock.calls.some(([err]) => hasIamErrorCode(err, 'IAM_POLICY_COMPILE_FAILED'))).toBe(true)
  })

  it('is Indeterminate before any of its patterns runs, in each evaluator', () => {
    const evaluated = evaluate([overBudget], requestOn('post'))
    expect(evaluated).toMatchObject({ allowed: false, reason: 'Policy evaluation error - denied (indeterminate)' })
    expect(() => evaluatePolicy(overBudget, requestOn('post'))).toThrow('IAM_POLICY_COMPILE_FAILED')
    expect(() => iamEvaluatePolicyFast(overBudget, requestOn('post'))).toThrow('IAM_POLICY_COMPILE_FAILED')
    const explained = explainEvaluation([overBudget], requestOn('post'), 'deny', subjectInfo)
    expect(explained.decision.allowed).toBe(false)
    expect(explained.policies[0]?.reason).toContain('steps together')
  })

  it('is NotApplicable where its targets do not match, as before', () => {
    expect(iamEvaluatePolicyFast(overBudget, requestOn('doc'))).toBeNull()
    expect(evaluate([overBudget, OPEN_DOC], requestOn('doc')).allowed).toBe(true)
  })
})

describe('the patterns of the policies one check reads', () => {
  const first = policyWith('bots-1', [NEAR_THE_LIMIT[0]!])
  const second = policyWith('bots-2', [NEAR_THE_LIMIT[1]!])

  it('are each read alone', () => {
    for (const policy of [first, second]) {
      expect(validatePolicy(policy).valid).toBe(true)
      expect(evaluate([policy], requestOn('post')).allowed).toBe(true)
    }
  })

  // Split over two policies, the patterns would cost what one policy may not.
  it.each(['and', 'allow-overrides', 'first-applicable'] as const)('share one budget under %s', (combine) => {
    const decision = evaluate([first, second], requestOn('post'), 'deny', combine)
    const explained = explainEvaluation([first, second], requestOn('post'), 'deny', subjectInfo, combine)
    if (combine === 'and') {
      expect(decision).toMatchObject({ allowed: false, policy: 'bots-2' })
      expect(explained.policies[1]?.reason).toContain('with the policies this check read before it')
    }
    expect(explained.decision.allowed).toBe(decision.allowed)
  })

  it('leave the policy built from the roles alone, whose grants the table reads one by one', () => {
    const roles: AccessControl.IRole[] = NEAR_THE_LIMIT.map((pattern, i) => ({
      id: `r${i}`,
      name: `r${i}`,
      permissions: [
        {
          action: 'read',
          conditions: { all: [{ field: 'environment.userAgent', operator: 'matches', value: pattern }] },
          resource: 'post',
        },
      ],
    }))
    const request = {
      ...requestOn('post'),
      environment: { userAgent: 'foo-bar-baz' },
      subject: { attributes: {}, id: 'u1', roles: ['r0'] },
    }
    expect(evaluate([rolesToPolicy(roles)], request).allowed).toBe(true)
  })

  it('reach the engine in development mode', async () => {
    const adapter = new IamMemoryAdapter({ policies: [first, second] })
    const engine = new IamEngine({ adapter, cacheTTL: 0, hooks: { onPolicyError: () => {} }, mode: 'development' })
    expect((await engine.check('u1', 'read', { attributes: {}, type: 'post' })).allowed).toBe(false)
  })

  it.each(['and', 'allow-overrides'] as const)(
    'share one budget in production, as in development, under %s',
    async (policyCombine) => {
      const errors = vi.spyOn(console, 'error').mockImplementation(() => {})
      try {
        const verdicts = []
        for (const mode of ['production', 'development'] as const) {
          const adapter = new IamMemoryAdapter({ policies: [first, second, OPEN_DOC] })
          const engine = new IamEngine({
            adapter,
            cacheTTL: 0,
            hooks: { onPolicyError: () => {} },
            mode,
            policyCombine,
          })
          verdicts.push(await engine.can('u1', 'read', { attributes: {}, type: 'post' }))
          verdicts.push(await engine.can('u1', 'read', { attributes: {}, type: 'doc' }))
        }
        const post = policyCombine === 'and' ? false : true
        expect(verdicts).toEqual([post, true, post, true])
        expect(errors.mock.calls.some(([message]) => String(message).includes('disagree'))).toBe(false)
      } finally {
        errors.mockRestore()
      }
    },
  )
})

describe('a stored policy past the budget, in production', () => {
  const overBudget = policyWith('bots', NEAR_THE_LIMIT.slice(0, 2))

  it('fails closed for that policy alone, in both modes and with no disagreement', async () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      for (const mode of ['production', 'development'] as const) {
        const onPolicyError = vi.fn()
        const adapter = new IamMemoryAdapter({ policies: [overBudget, OPEN_DOC] })
        const engine = new IamEngine({ adapter, cacheTTL: 0, hooks: { onPolicyError }, mode })
        expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
        expect(await engine.can('u1', 'read', { attributes: {}, type: 'doc' })).toBe(true)
        expect(onPolicyError.mock.calls.some(([err]) => hasIamErrorCode(err, 'IAM_POLICY_COMPILE_FAILED'))).toBe(true)
      }
      expect(errors.mock.calls.some(([message]) => String(message).includes('disagree'))).toBe(false)
    } finally {
      errors.mockRestore()
    }
  })
})

describe('explain() and a policy past the budget that casts no vote', () => {
  // About `write` only, so a `read` reaches none of its rules.
  const elsewhere = policyWith('bots-on-write', NEAR_THE_LIMIT.slice(0, 2), 'write')

  it('runs none of its patterns, and leaves its rules out', () => {
    const regex = new Map<string, RegExp>()
    const explained = explainEvaluation([elsewhere, OPEN_DOC], requestOn('post'), 'deny', subjectInfo, 'and', false, {
      regex,
    })
    expect(explained.policies[0]).toMatchObject({ applicable: false, rules: [] })
    expect([...regex.keys()]).toEqual([])
  })

  it('CONTROL: traces the rules of one within the budget, as before', () => {
    const regex = new Map<string, RegExp>()
    const within = policyWith('bot-on-write', [NEAR_THE_LIMIT[0]!], 'write')
    const explained = explainEvaluation([within], requestOn('post'), 'deny', subjectInfo, 'and', false, { regex })
    expect(explained.policies[0]?.applicable).toBe(false)
    expect(explained.policies[0]?.rules).toHaveLength(2)
  })

  it('runs none of the patterns of an applicable one either', () => {
    const regex = new Map<string, RegExp>()
    const overBudget = policyWith('bots', NEAR_THE_LIMIT.slice(0, 2))
    explainEvaluation([overBudget], requestOn('post'), 'deny', subjectInfo, 'and', false, { regex })
    expect([...regex.keys()]).toEqual([])
  })
})

// The steps are kept for each rules list. A caller who edits the list in place, keeping its length, must not leave a
// policy now past the budget read by its old count.
describe('a rules list changed in place', () => {
  const plain = (): AccessControl.IPolicy => policyWith('bots', [])
  const withPatterns = policyWith('bots', NEAR_THE_LIMIT.slice(0, 2)).rules[1]!

  it('is read afresh by the next table build', () => {
    const policy = plain()
    expect(compileTable([], [policy], 'and').residualPolicies).toEqual([])
    ;(policy.rules as AccessControl.IRule[]).splice(1, 1, withPatterns)
    expect(compileTable([], [policy], 'and').residualPolicies.map((p) => p.id)).toEqual(['bots'])
  })

  it('is read afresh by the public evaluators', () => {
    const policy = plain()
    expect(iamEvaluatePolicyFast(policy, requestOn('post'))).toBe(true)
    ;(policy.rules as AccessControl.IRule[]).splice(1, 1, withPatterns)
    expect(() => iamEvaluatePolicyFast(policy, requestOn('post'))).toThrow('IAM_POLICY_COMPILE_FAILED')
  })
})
