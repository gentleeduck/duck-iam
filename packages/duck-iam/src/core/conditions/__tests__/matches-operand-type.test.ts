import { describe, expect, it, vi } from 'vitest'
import { IamError, metaOf } from '../../errors'
import { evaluate } from '../../evaluate/evaluate'
import type { AccessControl, IamRequest } from '../../types'
import { evalCondition } from '../conditions.libs'

// Pins the operand-type guard to every OPERAND_TYPES operator, `matches` included:
// a wrong-typed operand throws (Indeterminate) instead of answering `false`.
function request(ua: string): IamRequest.IAccessRequest {
  return {
    action: 'read',
    environment: {},
    resource: { attributes: {}, type: 'post' },
    subject: { attributes: { ua }, id: 'u1', roles: [] },
  }
}

const FIELD = 'subject.attributes.ua'

describe('`matches` is bound by the operand-type guard', () => {
  // The cast builds what a seeded or migrated row can hold; `loadPolicies` does not validate.
  it.each([
    ['a number', 42],
    ['a boolean', true],
    ['null', null],
    ['an array', ['^curl']],
  ])('refuses %s pattern as Indeterminate, not false', (_label, value) => {
    expect(() =>
      evalCondition(request('curl/8.0'), { field: FIELD, operator: 'matches', value } as AccessControl.ICondition),
    ).toThrow('IAM_CONDITION_OPERAND_TYPE')
  })

  it('refuses an absent `value` as Indeterminate, not false', () => {
    expect(() =>
      evalCondition(request('curl/8.0'), { field: FIELD, operator: 'matches' } as AccessControl.ICondition),
    ).toThrow('IAM_CONDITION_OPERAND_TYPE')
  })

  it('names the field and the operator, so the bad row can be found', () => {
    try {
      evalCondition(request('curl/8.0'), { field: FIELD, operator: 'matches', value: 42 } as AccessControl.ICondition)
      expect.unreachable('a non-string pattern must not be answerable')
    } catch (err) {
      expect(err).toBeInstanceOf(IamError)
      const meta = metaOf(err as IamError<'IAM_CONDITION_OPERAND_TYPE'>, 'IAM_CONDITION_OPERAND_TYPE')
      expect(meta).toMatchObject({ field: FIELD, operator: 'matches' })
    }
  })

  it('control: a literal string pattern still matches, and still misses', () => {
    expect(evalCondition(request('curl/8.0'), { field: FIELD, operator: 'matches', value: '^curl' })).toBe(true)
    expect(evalCondition(request('wget/1.0'), { field: FIELD, operator: 'matches', value: '^curl' })).toBe(false)
  })

  // See `matches-user-sourced-value.test.ts`.
  it('refuses a $-sourced pattern as Indeterminate', () => {
    expect(() =>
      evalCondition(request('curl/8.0'), { field: FIELD, operator: 'matches', value: '$subject.attributes.ua' }),
    ).toThrow('IAM_CONDITION_USER_SOURCED_PATTERN')
  })

  it('refuses an uncompilable pattern as Indeterminate', () => {
    expect(() => evalCondition(request('curl/8.0'), { field: FIELD, operator: 'matches', value: '(a+)+$' })).toThrow(
      'IAM_CONDITION_PATTERN_REFUSED',
    )
  })
})

describe('a seeded deny rule with a non-string pattern still denies', () => {
  const policy: AccessControl.IPolicy = {
    algorithm: 'first-match',
    id: 'p',
    name: 'p',
    rules: [
      {
        actions: ['read'],
        // The row a validator never saw: `value` should be a string.
        conditions: { all: [{ field: FIELD, operator: 'matches', value: 42 }] } as AccessControl.IConditionGroup,
        effect: 'deny',
        id: 'block-agents',
        priority: 10,
        resources: ['post'],
      },
    ],
  }

  it('is Indeterminate, so the policy votes deny rather than retiring', () => {
    const onPolicyError = vi.fn()
    // `defaultEffect: 'allow'` is the hostile setting: reading the rule as "not met" would allow outright.
    expect(evaluate([policy], request('curl/8.0'), 'allow', 'and', onPolicyError).allowed).toBe(false)
    expect(onPolicyError).toHaveBeenCalled()
  })
})

// SECURITY: the pattern guards ran only once the field was text, so a field that was missing or held another type
// answered `false` first. A stored deny with a pattern the guard refuses was skipped for a subject without the field,
// and a `none` that held it let that subject in, and the broken row was never reported for them.
describe('a refused pattern is Indeterminate whatever the field holds', () => {
  const FIELD_EMAIL = 'subject.attributes.email'
  const refusedPatterns = [
    ['refused by the guard', '^(a+)+@spam\\.test$'],
    ['that does not compile', '^[@spam\\.test$'],
    ['too long', `^${'a'.repeat(1025)}$`],
  ] as const
  const requestWith = (attributes: Record<string, unknown>): IamRequest.IAccessRequest => ({
    action: 'post',
    environment: {},
    resource: { attributes: {}, type: 'comment' },
    subject: { attributes, id: 'anon', roles: [] } as IamRequest.IAccessRequest['subject'],
  })

  it.each(refusedPatterns)('a pattern %s, on a field that is missing or null', (_label, value) => {
    for (const attributes of [{}, { email: null }]) {
      expect(() => evalCondition(requestWith(attributes), { field: FIELD_EMAIL, operator: 'matches', value })).toThrow(
        'IAM_CONDITION_PATTERN_REFUSED',
      )
    }
  })

  it.each(refusedPatterns)('a stored deny with a pattern %s denies a subject without the field', (_label, value) => {
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'spam',
      name: 'spam',
      rules: [
        {
          actions: ['post'],
          conditions: { all: [{ field: FIELD_EMAIL, operator: 'matches', value }] },
          effect: 'deny',
          id: 'deny-spam',
          priority: 0,
          resources: ['comment'],
        },
        {
          actions: ['post'],
          conditions: { all: [] },
          effect: 'allow',
          id: 'post',
          priority: 0,
          resources: ['comment'],
        },
      ],
    }
    const onPolicyError = vi.fn()
    expect(evaluate([policy], requestWith({}), 'deny', 'and', onPolicyError).allowed).toBe(false)
    expect(onPolicyError).toHaveBeenCalled()
    // An allow that holds the pattern under `none` lets no one in either.
    const guard: AccessControl.IPolicy = {
      ...policy,
      rules: [
        {
          actions: ['post'],
          conditions: { none: [{ field: FIELD_EMAIL, operator: 'matches', value }] },
          effect: 'allow',
          id: 'not-spam',
          priority: 0,
          resources: ['comment'],
        },
      ],
    }
    expect(evaluate([guard], requestWith({}), 'deny').allowed).toBe(false)
  })

  it('CONTROL: a pattern the guard accepts still answers false for a missing field', () => {
    for (const attributes of [{}, { email: null }]) {
      expect(
        evalCondition(requestWith(attributes), { field: FIELD_EMAIL, operator: 'matches', value: '@spam\\.test$' }),
      ).toBe(false)
    }
    expect(
      evalCondition(requestWith({ email: 'bob@spam.test' }), {
        field: FIELD_EMAIL,
        operator: 'matches',
        value: '@spam\\.test$',
      }),
    ).toBe(true)
  })
})
