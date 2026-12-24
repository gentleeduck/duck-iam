import { describe, expect, it, vi } from 'vitest'
import { tableVerdict } from '../../../test/table-verdict'
import { MAX_REGEX_INPUT_LENGTH } from '../../conditions/conditions.libs'
import type { AccessControl, IamRequest } from '../../types'
import { evaluate, evaluatePolicyFast } from '../evaluate'

// SECURITY: an evaluation error is Indeterminate, not NotApplicable; otherwise padding the field a deny rule
// matches on (a >2048-char User-Agent) disables it and a sibling allow wins.
const OVERSIZED = 'curl'.padEnd(MAX_REGEX_INPUT_LENGTH + 1, 'x')

function request(userAgent: string): IamRequest.IAccessRequest {
  return {
    subject: { id: 'u1', roles: [], attributes: {} },
    action: 'read',
    resource: { type: 'post', attributes: {} },
    environment: { userAgent },
  }
}

const allowAll: AccessControl.IPolicy = {
  id: 'p-allow',
  name: 'allow',
  algorithm: 'first-match',
  rules: [
    { id: 'r-allow', effect: 'allow', priority: 1, actions: ['read'], resources: ['post'], conditions: { all: [] } },
  ],
}

const denyBots: AccessControl.IPolicy = {
  id: 'p-deny-bots',
  name: 'deny bots',
  algorithm: 'first-match',
  rules: [
    {
      id: 'r-deny',
      effect: 'deny',
      priority: 10,
      actions: ['*'],
      resources: ['*'],
      conditions: { all: [{ field: 'environment.userAgent', operator: 'matches', value: 'curl' }] },
    },
  ],
}

/** Only allow rules: a throw here casts the `defaultEffect` vote, never abstains. */
const allowOnlyThatThrows: AccessControl.IPolicy = {
  id: 'p-allow-throws',
  name: 'allow throws',
  algorithm: 'first-match',
  rules: [
    {
      id: 'r-allow-throws',
      effect: 'allow',
      priority: 5,
      actions: ['*'],
      resources: ['*'],
      conditions: { all: [{ field: 'environment.userAgent', operator: 'matches', value: 'curl' }] },
    },
  ],
}

describe("evaluate ('and') with a throwing deny policy", () => {
  it('denies rather than skipping the deny policy', () => {
    const onPolicyError = vi.fn()
    const decision = evaluate([allowAll, denyBots], request(OVERSIZED), 'deny', 'and', onPolicyError)
    expect(decision.allowed).toBe(false)
    expect(onPolicyError).toHaveBeenCalledOnce()
  })

  it('control: a normal-length matching user agent also denies', () => {
    expect(evaluate([allowAll, denyBots], request('curl'), 'deny', 'and').allowed).toBe(false)
  })

  // Skipping it would drop its `defaultEffect` vote - a deny - so padding the user agent would buy an allow.
  it('an allow-only policy that throws still casts its defaultEffect vote', () => {
    const onPolicyError = vi.fn()
    const decision = evaluate([allowAll, allowOnlyThatThrows], request(OVERSIZED), 'deny', 'and', onPolicyError)
    expect(decision.allowed).toBe(false)
    expect(decision.applicable).not.toBe(false)
    expect(onPolicyError).toHaveBeenCalledOnce()
  })

  it('control: the same throw under defaultEffect allow votes allow and flags failOpen', () => {
    const signals = { failOpen: false }
    const decision = evaluate([allowAll, allowOnlyThatThrows], request(OVERSIZED), 'allow', 'and', vi.fn(), signals)
    expect(decision.allowed).toBe(true)
    expect(signals.failOpen).toBe(true)
  })
})

describe("the table ('and') with a throwing deny policy", () => {
  it('denies rather than skipping the deny policy', () => {
    const onPolicyError = vi.fn()
    expect(tableVerdict([allowAll, denyBots], request(OVERSIZED), 'deny', 'and', onPolicyError)).toBe(false)
    expect(onPolicyError).toHaveBeenCalledOnce()
  })

  // The table must match the interpreter, or prod and dev disagree on this input.
  it('an allow-only policy that throws still casts its defaultEffect vote', () => {
    expect(tableVerdict([allowAll, allowOnlyThatThrows], request(OVERSIZED), 'deny', 'and')).toBe(false)
  })
})

// With no sibling allow, a throwing deny must not fall through to `defaultEffect: 'allow'`.
describe.each(['and', 'allow-overrides'] as const)('fail-open engine (%s), lone throwing deny', (combine) => {
  it('evaluate denies', () => {
    expect(evaluate([denyBots], request(OVERSIZED), 'allow', combine).allowed).toBe(false)
  })

  it('the table denies', () => {
    expect(tableVerdict([denyBots], request(OVERSIZED), 'allow', combine)).toBe(false)
  })

  it('control: an allow-only throwing policy still defaults to allow', () => {
    expect(evaluate([allowOnlyThatThrows], request(OVERSIZED), 'allow', combine).allowed).toBe(true)
  })
})

/** The fast path could answer this from its first allow without ever running the throwing deny. */
const allowThenThrowingDeny: AccessControl.IPolicy = {
  id: 'p-early-return',
  name: 'early return',
  algorithm: 'allow-overrides',
  rules: [
    { id: 'r-allow', effect: 'allow', priority: 2, actions: ['read'], resources: ['post'], conditions: { all: [] } },
    {
      id: 'r-deny-throws',
      effect: 'deny',
      priority: 2,
      actions: ['read'],
      resources: ['*'],
      conditions: { all: [{ field: 'environment.userAgent', operator: 'matches', value: 'curl' }] },
    },
  ],
}

describe('a throwing rule the fast path would skip past', () => {
  it('makes both engines agree, rather than only the one that reached the rule', () => {
    const slow = evaluate([allowThenThrowingDeny], request(OVERSIZED), 'deny', 'and', vi.fn()).allowed
    const fast = tableVerdict([allowThenThrowingDeny], request(OVERSIZED), 'deny', 'and', vi.fn())
    expect(fast).toBe(slow)
    expect(fast).toBe(false)
  })

  // Control: without the oversized input both engines allow, so the test above is not "everything denies".
  it('still allows both ways on a normal-length user agent', () => {
    expect(evaluate([allowThenThrowingDeny], request('firefox'), 'deny', 'and').allowed).toBe(true)
    expect(tableVerdict([allowThenThrowingDeny], request('firefox'), 'deny', 'and')).toBe(true)
  })

  // Control: the throwing rule is on a cell the request never touches, so delegation must not change this verdict.
  it('agrees on a precomputed cell whose sibling rule throws', () => {
    const policy: AccessControl.IPolicy = {
      id: 'p-precomputed',
      name: 'precomputed',
      algorithm: 'deny-overrides',
      rules: [
        { id: 'r-a', effect: 'allow', priority: 1, actions: ['read'], resources: ['post'], conditions: { all: [] } },
        {
          id: 'r-d',
          effect: 'deny',
          priority: 1,
          actions: ['read'],
          resources: ['comment'],
          conditions: { all: [{ field: 'environment.userAgent', operator: 'matches', value: 'curl' }] },
        },
      ],
    }
    const slow = evaluate([policy], request(OVERSIZED), 'deny', 'and', vi.fn()).allowed
    expect(tableVerdict([policy], request(OVERSIZED), 'deny', 'and', vi.fn())).toBe(slow)
    expect(evaluatePolicyFast(policy, request(OVERSIZED), 'deny')).toBe(slow)
  })
})

// In development the decision names the policy that decided, as explain() does. One that could not be evaluated was
// left unnamed, so a deny it cast could not be traced to it.
describe('a decision cast by a policy that could not be evaluated names that policy', () => {
  it.each(['and', 'allow-overrides', 'first-applicable'] as const)('under combine %s', (combine) => {
    expect(evaluate([denyBots], request(OVERSIZED), 'deny', combine).policy).toBe('p-deny-bots')
    expect(evaluate([allowOnlyThatThrows], request(OVERSIZED), 'deny', combine).policy).toBe('p-allow-throws')
  })
})
