import { describe, expect, it } from 'vitest'
import { MAX_REGEX_INPUT_LENGTH } from '../../conditions/conditions.libs'
import { rolesToPolicy } from '../../rbac/rbac'
import type { AccessControl, IamRequest } from '../../types'
import { evaluate, evaluatePolicy, evaluatePolicyFast } from '../evaluate'
import { indexPolicy } from '../evaluate.libs'

// Pins the `idx.mayThrow` delegation in `evaluatePolicyFast`, which the oracle cannot see (it compares the interpreter
// with itself there). Only `allow-overrides` fails without it today; the others guard future short-circuits.
const OVERSIZED = 'curl'.padEnd(MAX_REGEX_INPUT_LENGTH + 1, 'x')

function request(userAgent: string): IamRequest.IAccessRequest {
  return {
    action: 'read',
    environment: { userAgent },
    resource: { attributes: {}, type: 'post' },
    subject: { attributes: { level: 3 }, id: 'u1', roles: [] },
  }
}

/** A rule whose `matches` throws when the user agent is oversized. */
function throwingRule(id: string, effect: AccessControl.Effect): AccessControl.IRule {
  return {
    actions: ['read'],
    conditions: { all: [{ field: 'environment.userAgent', operator: 'matches', value: 'curl' }] },
    effect,
    id,
    priority: 1,
    resources: ['post'],
  }
}

/** An unconditional rule - the one the fast path can answer from its precomputed map. */
function plainRule(id: string, effect: AccessControl.Effect): AccessControl.IRule {
  return { actions: ['read'], conditions: { all: [] }, effect, id, priority: 1, resources: ['post'] }
}

const CASES: { name: string; policy: AccessControl.IPolicy }[] = [
  {
    name: 'allow-overrides returns on its first unconditional allow',
    policy: {
      algorithm: 'allow-overrides',
      id: 'p-allow-first',
      name: 'p',
      rules: [plainRule('r-ok', 'allow'), throwingRule('r-boom', 'deny')],
    },
  },
  {
    name: 'deny-overrides finds no deny among the rules it evaluates',
    policy: {
      algorithm: 'deny-overrides',
      id: 'p-deny-scan',
      name: 'p',
      rules: [plainRule('r-ok', 'allow'), throwingRule('r-boom', 'allow')],
    },
  },
  {
    name: 'first-match takes the first rule and stops',
    policy: {
      algorithm: 'first-match',
      id: 'p-first',
      name: 'p',
      rules: [plainRule('r-ok', 'allow'), throwingRule('r-boom', 'deny')],
    },
  },
  {
    name: 'highest-priority is decided by a rule that does not throw',
    policy: {
      algorithm: 'highest-priority',
      id: 'p-prio',
      name: 'p',
      rules: [
        { ...plainRule('r-ok', 'allow'), priority: 10 },
        { ...throwingRule('r-boom', 'deny'), priority: 1 },
      ],
    },
  },
]

describe('a policy that can throw is decided by the interpreter, whatever the fast path would have said', () => {
  it.each(CASES)('$name', ({ policy }) => {
    // The premise: this policy really is one the delegation applies to. Without
    // it the case could pass because nothing throws at all.
    expect(indexPolicy(policy).mayThrow, 'this policy is not throwable - the case proves nothing').toBe(true)

    const req = request(OVERSIZED)
    // Nothing absorbs the throw at this level, so agreeing means the fast path raises where the interpreter does.
    expect(() => evaluatePolicy(policy, req, 'deny'), 'the interpreter did not throw - premise gone').toThrow()
    expect(
      () => evaluatePolicyFast(policy, req, 'deny'),
      'the fast path answered where the interpreter threw',
    ).toThrow()

    // And the verdict a request actually gets: Indeterminate casts `defaultEffect`, which is deny.
    expect(evaluate([policy], req, 'deny').allowed, 'an unevaluable policy must not allow').toBe(false)
  })

  const CONDITION = { field: 'subject.id', operator: 'eq', value: 'u1' }
  it.each<[string, unknown]>([
    ['a condition without a `field`', { all: [{ operator: 'eq', value: 'u1' }] }],
    ['a condition whose `field` is a number', { all: [{ ...CONDITION, field: 5 }] }],
    ['one condition where a group belongs', CONDITION],
    ['a list where a group belongs', [CONDITION]],
    ['a list where a condition belongs', { all: [CONDITION, [CONDITION]] }],
    ['a list of an empty group', [{}]],
  ])('an unreadable deny is not skipped behind an allow: %s', (_name, conditions) => {
    const deny = { ...plainRule('r-deny', 'deny'), conditions } as AccessControl.IRule
    const policy: AccessControl.IPolicy = {
      algorithm: 'allow-overrides',
      id: 'p',
      name: 'p',
      rules: [plainRule('r-ok', 'allow'), deny],
    }
    const req = request('curl/8.0')
    expect(() => evaluatePolicy(policy, req, 'deny'), 'the interpreter did not throw - premise gone').toThrow()
    expect(() => evaluatePolicyFast(policy, req, 'deny'), 'the fast path skipped the deny').toThrow()
  })

  /** `items` with a hole after them; `some`, which the index read the list with, passes over a hole. */
  const holed = (...items: unknown[]): unknown[] => {
    const list = [...items]
    list.length += 1
    return list
  }
  it.each<[string, unknown]>([
    ['null in a list', { all: [CONDITION, null] }],
    ['a string in a list', { any: ['x'] }],
    ['a hole in a list', { all: holed(CONDITION) }],
    ['a hole in none', { none: holed() }],
  ])('a deny with an item that is not an object is not skipped behind an allow: %s', (_name, conditions) => {
    const deny = { ...plainRule('r-deny', 'deny'), conditions } as AccessControl.IRule
    const policy: AccessControl.IPolicy = {
      algorithm: 'allow-overrides',
      id: 'p',
      name: 'p',
      rules: [plainRule('r-ok', 'allow'), deny],
    }
    const req = request('curl/8.0')
    expect(indexPolicy(policy).mayThrow).toBe(true)
    expect(() => evaluatePolicy(policy, req, 'deny')).toThrow('IAM_CONDITION_GROUP_INVALID')
    expect(() => evaluatePolicyFast(policy, req, 'deny')).toThrow('IAM_CONDITION_GROUP_INVALID')
  })

  // SECURITY: JSON writes each operand as `null`, so the evaluator refuses them as the validator does, and the index
  // must send such a policy to the interpreter rather than answer it.
  it.each<[string, string, unknown]>([
    ['eq NaN', 'eq', Number.NaN],
    ['in [Infinity, 3]', 'in', [Number.POSITIVE_INFINITY, 3]],
    ['in [3, ]', 'in', holed(3)],
  ])('a deny whose operand JSON would write as null is not skipped behind an allow: %s', (_name, operator, value) => {
    const deny = {
      ...plainRule('r-deny', 'deny'),
      conditions: { all: [{ field: 'subject.attributes.level', operator, value }] },
    } as AccessControl.IRule
    const policy: AccessControl.IPolicy = {
      algorithm: 'allow-overrides',
      id: 'p',
      name: 'p',
      rules: [plainRule('r-ok', 'allow'), deny],
    }
    const req = request('curl/8.0')
    expect(indexPolicy(policy).mayThrow).toBe(true)
    expect(() => evaluatePolicy(policy, req, 'deny')).toThrow('IAM_CONDITION_OPERAND_TYPE')
    expect(() => evaluatePolicyFast(policy, req, 'deny')).toThrow('IAM_CONDITION_OPERAND_TYPE')
  })

  it('the same policies allow when nothing throws - the deny above is the throw, not the shape', () => {
    // Control: a fast path that always answered `false` would pass the assertions above and fail here.
    const req = request('curl/8.0')
    for (const { policy } of CASES) {
      expect(evaluatePolicy(policy, req, 'deny').allowed, `${policy.id} interpreter`).toBe(true)
      expect(evaluatePolicyFast(policy, req, 'deny'), `${policy.id} fast path`).toBe(true)
    }
  })

  // PERF: the index walks the conditions only of a rule that has some, since one without cannot throw from them.
  it('a rule with conditions after unconditional ones still sends the policy to the interpreter', () => {
    const policy: AccessControl.IPolicy = {
      algorithm: 'allow-overrides',
      id: 'p-late',
      name: 'p',
      rules: [
        plainRule('r-ok', 'allow'),
        // `{}` is no conditions to the engine; the type asks for one of the three keys.
        { ...plainRule('r-empty', 'allow'), conditions: {} as AccessControl.IConditionGroup },
        throwingRule('r-boom', 'deny'),
      ],
    }
    expect(indexPolicy(policy).mayThrow).toBe(true)
    expect(() => evaluatePolicyFast(policy, request(OVERSIZED), 'deny')).toThrow()
  })

  it('a rule with no conditions and an effect it cannot read still sends the policy to the interpreter', () => {
    const odd = { ...plainRule('r-odd', 'allow'), effect: 'maybe' } as unknown as AccessControl.IRule
    const policy: AccessControl.IPolicy = { algorithm: 'deny-overrides', id: 'p-odd', name: 'p', rules: [odd] }
    expect(indexPolicy(policy).mayThrow).toBe(true)
  })

  it('a policy with no throwable condition still takes the fast path', () => {
    // PERF: the delegation must stay narrow, or every policy pays the interpreter's price.
    const policy: AccessControl.IPolicy = {
      algorithm: 'allow-overrides',
      id: 'p-plain',
      name: 'p',
      rules: [plainRule('r-ok', 'allow')],
    }
    expect(indexPolicy(policy).mayThrow).toBe(false)
    expect(evaluatePolicyFast(policy, request('curl/8.0'), 'deny')).toBe(true)
  })
})

// The allow-only policy built from the roles skips a grant whose condition throws, in the interpreter. The fast path
// threw instead, from a condition that reads a request field of the wrong type, which no index can see coming.
describe('the policy built from the roles answers alike when a grant throws', () => {
  const roles: AccessControl.IRole[] = [
    {
      id: 'sized',
      name: 'Sized',
      permissions: [
        {
          action: 'read',
          conditions: { all: [{ field: 'resource.attributes.size', operator: 'gt', value: 5 }] },
          resource: 'post',
        },
      ],
    },
    { id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'post' }] },
  ]
  const policy = rolesToPolicy(roles)
  const req = (roleIds: string[]): IamRequest.IAccessRequest => ({
    action: 'read',
    resource: { attributes: { size: 'big' }, type: 'post' },
    subject: { attributes: {}, id: 'u1', roles: roleIds },
  })

  it.each([
    ['a role whose grant throws, beside one that allows', ['sized', 'reader'], true],
    ['only the role whose grant throws', ['sized'], false],
  ])('%s', (_, roleIds, allowed) => {
    const slow = evaluatePolicy(policy, req(roleIds), 'deny')
    expect(slow.allowed).toBe(allowed)
    expect(evaluatePolicyFast(policy, req(roleIds), 'deny')).toBe(slow.applicable === false ? null : slow.allowed)
    expect(evaluate([policy], req(roleIds), 'deny').allowed).toBe(allowed)
  })
})
