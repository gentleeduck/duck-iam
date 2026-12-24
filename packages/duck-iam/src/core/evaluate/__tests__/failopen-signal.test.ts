import { describe, expect, it } from 'vitest'
import { tableVerdict } from '../../../test/table-verdict'
import type { AccessControl, IamRequest } from '../../types'
import { evaluate, evaluatePolicyFast, type IEvalSignals } from '../evaluate'

// `failOpen` must also fire when an applicable policy's rules all evaluated false and `defaultEffect: 'allow'`
// decided - the common way a policy set stops denying - not only when no policy applied.
type Sig = IEvalSignals

function request(tier: string): IamRequest.IAccessRequest {
  return {
    action: 'read',
    environment: {},
    resource: { attributes: {}, type: 'doc' },
    subject: { attributes: { tier }, id: 'u1', roles: [] },
  }
}

/** One deny rule, shaped for the request, whose condition does not hold. */
function denyBanned(id: string): AccessControl.IPolicy {
  return {
    algorithm: 'deny-overrides',
    id,
    name: id,
    rules: [
      {
        actions: ['read'],
        conditions: { all: [{ field: 'subject.attributes.tier', operator: 'eq', value: 'banned' }] },
        effect: 'deny',
        id: `${id}-r`,
        priority: 1,
        resources: ['doc'],
      },
    ],
  }
}

/**
 * One deny rule whose condition compares with the request and does not hold. Such a comparison may throw, and a policy
 * that may throw is handed to the other engine whole.
 */
const denyByReference: AccessControl.IPolicy = {
  algorithm: 'deny-overrides',
  id: 'p-ref',
  name: 'ref',
  rules: [
    {
      actions: ['*'],
      conditions: { all: [{ field: 'action', operator: 'neq', value: '$action' }] },
      effect: 'deny',
      id: 'r-ref',
      priority: 1,
      resources: ['doc'],
    },
  ],
}

/** One allow rule that may throw as well, and holds. */
const allowByReference: AccessControl.IPolicy = {
  ...denyByReference,
  id: 'p-ref-allow',
  rules: denyByReference.rules.map((rule) => ({
    ...rule,
    conditions: { all: [{ field: 'action', operator: 'eq', value: '$action' }] },
    effect: 'allow',
  })),
}

/** An explicit allow that no fallback is involved in. */
const allowRule: AccessControl.IPolicy = {
  algorithm: 'first-match',
  id: 'p-allow',
  name: 'allow',
  rules: [
    { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'r-allow', priority: 1, resources: ['doc'] },
  ],
}

/** Not shaped for this request at all: NotApplicable, contributes no vote. */
const unrelated: AccessControl.IPolicy = {
  algorithm: 'first-match',
  id: 'p-unrelated',
  name: 'unrelated',
  rules: [
    { actions: ['write'], conditions: { all: [] }, effect: 'deny', id: 'r-w', priority: 1, resources: ['other'] },
  ],
}

function run(
  policies: AccessControl.IPolicy[],
  defaultEffect: AccessControl.Effect,
  combine: AccessControl.PolicyCombine,
): { slow: { allowed: boolean; failOpen: boolean }; fast: { allowed: boolean; failOpen: boolean } } {
  const slowSignals: Sig = {}
  const allowed = evaluate(policies, request('gold'), defaultEffect, combine, undefined, slowSignals).allowed
  const fastSignals: Sig = {}
  const fast = tableVerdict(policies, request('gold'), defaultEffect, combine, undefined, fastSignals)
  return {
    fast: { allowed: fast, failOpen: fastSignals.failOpen === true },
    slow: { allowed, failOpen: slowSignals.failOpen === true },
  }
}

describe('failOpen on an applicable policy whose rules all evaluated false', () => {
  it.each(['and', 'allow-overrides'] as const)('%s: raised in both engines', (combine) => {
    const { slow, fast } = run([denyBanned('p1')], 'allow', combine)
    expect(slow).toEqual({ allowed: true, failOpen: true })
    expect(fast).toEqual({ allowed: true, failOpen: true })
  })

  it('first-applicable: raised (interpreter only - production blocks this combine)', () => {
    const signals: Sig = {}
    const decision = evaluate([denyBanned('p1')], request('gold'), 'allow', 'first-applicable', undefined, signals)
    expect(decision.allowed).toBe(true)
    expect(signals.failOpen).toBe(true)
  })

  // The decision's own `reason` already said the allow came from the fallback
  // while the flag stayed false. They must not disagree.
  it("agrees with the decision's own reason", () => {
    const signals: Sig = {}
    const decision = evaluate([denyBanned('p1')], request('gold'), 'allow', 'and', undefined, signals)
    expect(decision.reason).toMatch(/No matching rules/i)
    expect(signals.failOpen).toBe(true)
  })
})

describe('failOpen is not raised where the allow is real', () => {
  it.each(['and', 'allow-overrides'] as const)('%s: an explicit allow rule fired', (combine) => {
    const { slow, fast } = run([allowRule], 'allow', combine)
    expect(slow).toEqual({ allowed: true, failOpen: false })
    expect(fast).toEqual({ allowed: true, failOpen: false })
  })

  it.each(['and', 'allow-overrides'] as const)('%s: an allow rule fired that may throw', (combine) => {
    const { slow, fast } = run([allowByReference], 'allow', combine)
    expect(slow).toEqual({ allowed: true, failOpen: false })
    expect(fast).toEqual({ allowed: true, failOpen: false })
  })

  // A deny verdict is never a fail-open, even though a sibling policy defaulted.
  it('and: the verdict is deny', () => {
    const denyAll: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'p-deny',
      name: 'deny',
      rules: [
        { actions: ['read'], conditions: { all: [] }, effect: 'deny', id: 'r-d', priority: 1, resources: ['doc'] },
      ],
    }
    const { slow, fast } = run([denyBanned('p1'), denyAll], 'allow', 'and')
    expect(slow).toEqual({ allowed: false, failOpen: false })
    expect(fast).toEqual({ allowed: false, failOpen: false })
  })

  it('defaultEffect deny never raises it', () => {
    for (const combine of ['and', 'allow-overrides'] as const) {
      const { slow, fast } = run([denyBanned('p1')], 'deny', combine)
      expect(slow.failOpen).toBe(false)
      expect(fast.failOpen).toBe(false)
    }
  })
})

// Under allow-overrides an allow by a rule decides whatever the fallback says, so the allow does not rest on it. The
// table raised failOpen for a defaulting sibling all the same, and the interpreter did when the sibling came first.
describe('allow-overrides: an explicit allow beside a defaulting policy', () => {
  it.each([
    ['after it', [allowRule, denyBanned('p1')]],
    ['before it', [denyBanned('p1'), allowRule]],
    ['before it, with a rule that may throw', [denyByReference, allowRule]],
  ])('raises nothing, with the explicit allow %s', (_, policies) => {
    const { slow, fast } = run(policies, 'allow', 'allow-overrides')
    expect(slow).toEqual({ allowed: true, failOpen: false })
    expect(fast).toEqual({ allowed: true, failOpen: false })
  })

  it('is still raised under and, where the defaulting policy could have denied', () => {
    const { slow, fast } = run([denyBanned('p1'), allowRule], 'allow', 'and')
    expect(slow).toEqual({ allowed: true, failOpen: true })
    expect(fast).toEqual({ allowed: true, failOpen: true })
  })
})

describe('the pre-existing shape still works', () => {
  it('no applicable policy at all', () => {
    const { slow, fast } = run([unrelated], 'allow', 'and')
    expect(slow).toEqual({ allowed: true, failOpen: true })
    expect(fast).toEqual({ allowed: true, failOpen: true })
  })

  it('no policies configured', () => {
    const { slow, fast } = run([], 'allow', 'and')
    expect(slow).toEqual({ allowed: true, failOpen: true })
    expect(fast).toEqual({ allowed: true, failOpen: true })
  })
})

describe('voteSource says when defaultEffect gave the vote of one policy', () => {
  const unmet: AccessControl.IPolicy = {
    ...allowRule,
    rules: allowRule.rules.map((rule) => ({
      ...rule,
      conditions: { all: [{ field: 'action', operator: 'eq', value: 'other' }] },
    })),
  }

  for (const defaultEffect of ['allow', 'deny'] as const) {
    it.each([
      ['deny-overrides, no rule fired', denyBanned('p1'), true],
      ['allow-overrides, no rule fired', { ...unmet, algorithm: 'allow-overrides' }, true],
      ['first-match, no rule fired', unmet, true],
      ['a rule that may throw, not fired', denyByReference, true],
      ['a rule that may throw, fired', allowByReference, false],
      ['a rule fired', allowRule, false],
      ['nothing to say about the request', unrelated, false],
    ] satisfies [string, AccessControl.IPolicy, boolean][])(
      `default ${defaultEffect}: %s`,
      (_name, policy, expected) => {
        const source = { fromDefault: !expected }
        const vote = evaluatePolicyFast(policy, request('free'), defaultEffect, undefined, source)
        expect(source.fromDefault).toBe(expected)
        if (expected) expect(vote).toBe(defaultEffect === 'allow')
      },
    )
  }
})

// A metric that moves in development but not in production is worse than none. Development runs both engines and
// reports the signal when either raises it.
describe('dev/prod parity of the signal', () => {
  const sets: Array<[string, AccessControl.IPolicy[]]> = [
    ['defaulting only', [denyBanned('p1')]],
    ['defaulting twice', [denyBanned('p1'), denyBanned('p2')]],
    ['defaulting + explicit allow', [denyBanned('p1'), allowRule]],
    ['explicit allow + defaulting', [allowRule, denyBanned('p1')]],
    ['defaulting + unrelated', [denyBanned('p1'), unrelated]],
    ['explicit allow only', [allowRule]],
    ['unrelated only', [unrelated]],
    ['a rule that may throw, defaulting', [denyByReference]],
    ['a rule that may throw, defaulting + explicit allow', [denyByReference, allowRule]],
    ['unrelated + a rule that may throw, defaulting', [unrelated, denyByReference]],
  ]

  for (const [name, policies] of sets) {
    for (const combine of ['and', 'allow-overrides'] as const) {
      for (const defaultEffect of ['allow', 'deny'] as const) {
        it(`${name} / ${combine} / ${defaultEffect}`, () => {
          const { slow, fast } = run(policies, defaultEffect, combine)
          const development = { allowed: slow.allowed, failOpen: slow.failOpen || fast.failOpen }
          expect(fast).toEqual(development)
        })
      }
    }
  }
})
