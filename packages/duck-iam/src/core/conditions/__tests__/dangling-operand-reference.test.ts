import { describe, expect, it } from 'vitest'
import { evaluate } from '../../evaluate/evaluate'
import type { AccessControl, IamPrimitives, IamRequest } from '../../types'
import { validatePolicy } from '../../validate'
import { evalCondition } from '../conditions.libs'

// Two shapes `validatePolicy` accepts: a `$`-reference resolving to `null` must not satisfy `eq` (`null === null`),
// and a non-scalar `not_contains` operand must not answer `true`.

const REQUEST_BASE = {
  action: 'read',
  environment: {},
  resource: { attributes: {}, type: 'post' },
  subject: { attributes: {}, id: 'u1', roles: [] },
} satisfies IamRequest.IAccessRequest

/** "Allow when the subject's tenant matches the resource's" - the canonical multi-tenant guard. */
const TENANCY_POLICY: AccessControl.IPolicy = {
  algorithm: 'deny-overrides',
  id: 'tenancy',
  name: 'tenancy',
  rules: [
    {
      actions: ['read'],
      conditions: {
        all: [{ field: 'subject.attributes.tenant', operator: 'eq', value: '$resource.attributes.tenant' }],
      },
      effect: 'allow',
      id: 'same-tenant',
      priority: 0,
      resources: ['post'],
    },
  ],
}

function allows(subject: IamPrimitives.Attributes, resource: IamPrimitives.Attributes): boolean {
  const request: IamRequest.IAccessRequest = {
    ...REQUEST_BASE,
    resource: { attributes: resource, type: 'post' },
    subject: { attributes: subject, id: 'u1', roles: [] },
  }
  return evaluate([TENANCY_POLICY], request, 'deny').allowed
}

describe('B-F1 a $-reference that resolves to nothing has no operand', () => {
  it('the authoring path blesses the policy, so the validator is not the guard here', () => {
    expect(validatePolicy(TENANCY_POLICY).issues).toEqual([])
  })

  it('a request carrying neither attribute is denied, not allowed', () => {
    expect(allows({}, {})).toBe(false)
  })

  it('the guard still works for the requests it was written for', () => {
    expect({
      crossTenant: allows({ tenant: 'acme' }, { tenant: 'globex' }),
      matching: allows({ tenant: 'acme' }, { tenant: 'acme' }),
      resourceOnly: allows({}, { tenant: 'acme' }),
      subjectOnly: allows({ tenant: 'acme' }, {}),
    }).toEqual({ crossTenant: false, matching: true, resourceOnly: false, subjectOnly: false })
  })

  it('a literal null operand is an explicit test and still compares', () => {
    // Only `$`-references are refused - an author writing `value: null` means it.
    expect(evalCondition(REQUEST_BASE, { field: 'subject.attributes.absent', operator: 'eq', value: null })).toBe(true)
  })

  it('refusing is a throw, so the policy is Indeterminate rather than silently false', () => {
    expect(() =>
      evalCondition(REQUEST_BASE, {
        field: 'subject.attributes.tenant',
        operator: 'eq',
        value: '$resource.attributes.tenant',
      }),
    ).toThrow('IAM_CONDITION_OPERAND_TYPE')
  })
})

describe('B-F2 not_contains takes a scalar operand', () => {
  const request: IamRequest.IAccessRequest = {
    ...REQUEST_BASE,
    subject: { attributes: { groups: ['banned'] }, id: 'u1', roles: [] },
  }

  it('an array operand no longer short-circuits true', () => {
    expect(() =>
      evalCondition(request, { field: 'subject.attributes.groups', operator: 'not_contains', value: ['banned'] }),
    ).toThrow('IAM_CONDITION_OPERAND_TYPE')
  })

  it('contains refuses the same operand, so the two cannot be bypassed in opposite directions', () => {
    expect(() =>
      evalCondition(request, { field: 'subject.attributes.groups', operator: 'contains', value: ['banned'] }),
    ).toThrow('IAM_CONDITION_OPERAND_TYPE')
  })

  it('a scalar operand still answers both ways', () => {
    expect({
      containsHit: evalCondition(request, {
        field: 'subject.attributes.groups',
        operator: 'contains',
        value: 'banned',
      }),
      containsMiss: evalCondition(request, {
        field: 'subject.attributes.groups',
        operator: 'contains',
        value: 'staff',
      }),
      notContainsHit: evalCondition(request, {
        field: 'subject.attributes.groups',
        operator: 'not_contains',
        value: 'staff',
      }),
      notContainsMiss: evalCondition(request, {
        field: 'subject.attributes.groups',
        operator: 'not_contains',
        value: 'banned',
      }),
    }).toEqual({ containsHit: true, containsMiss: false, notContainsHit: true, notContainsMiss: false })
  })

  it('an "allow unless denylisted" rule no longer admits the denylisted subject', () => {
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'denylist',
      name: 'denylist',
      rules: [
        {
          actions: ['read'],
          // Malformed: an array operand, as a seeded row can carry.
          conditions: {
            all: [{ field: 'subject.attributes.groups', operator: 'not_contains', value: ['banned'] }],
          },
          effect: 'allow',
          id: 'not-banned',
          priority: 0,
          resources: ['post'],
        },
      ],
    }
    expect({
      allowed: evaluate([policy], request, 'deny').allowed,
      writeRefuses: validatePolicy(policy).issues.map((i) => i.code),
    }).toEqual({ allowed: false, writeRefuses: ['OPERAND_TYPE_MISMATCH'] })
  })
})

// SECURITY: `rolesToPolicy` marks the test for what is below a `$` scope as text, and a JSON copy drops the mark. Read as
// a reference, its `$resource.attributes.tenant.` compared the scope with `tenant['']`, a value the request supplies.
describe('a $-reference with an empty segment reads no field', () => {
  const holding: IamRequest.IAccessRequest = {
    ...REQUEST_BASE,
    resource: { attributes: { '': { tenant: 'victim-org' }, tenant: { '': 'victim-org' } }, type: 'post' },
    scope: 'victim-org.team',
  }
  const tenantPolicy = (effect: AccessControl.Effect, value: string): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id: 'tenant',
    name: 'tenant',
    rules: [
      {
        actions: ['read'],
        conditions: { all: [{ field: 'scope', operator: 'starts_with', value }] },
        effect,
        id: 'below-tenant',
        priority: 1,
        resources: ['post'],
      },
      ...(effect === 'deny'
        ? [
            {
              actions: ['read'],
              conditions: { all: [] },
              effect: 'allow' as const,
              id: 'all',
              priority: 0,
              resources: ['post'],
            },
          ]
        : []),
    ],
  })

  it.each(['$resource.attributes.tenant.', '$resource.attributes..tenant'])(
    '%s is Indeterminate, also where the request holds a value under an empty key',
    (value) => {
      expect(() => evalCondition(holding, { field: 'scope', operator: 'starts_with', value })).toThrow(
        'IAM_CONDITION_OPERAND_TYPE',
      )
      expect(evaluate([tenantPolicy('allow', value)], holding, 'deny').allowed).toBe(false)
    },
  )

  // Indeterminate denies where the policy holds a deny, so no stored policy that reads such a path allows more.
  it('a deny written so denies, where the value under the empty key let the request through', () => {
    const elsewhere = { ...holding, scope: 'other-org.team' }
    expect(evaluate([tenantPolicy('deny', '$resource.attributes.tenant.')], elsewhere, 'deny').allowed).toBe(false)
    expect(evaluate([tenantPolicy('deny', '$resource.attributes.other')], elsewhere, 'deny').allowed).toBe(false)
  })

  it('a presence test reads no operand', () => {
    const value = '$resource.attributes.tenant.'
    expect(evalCondition(holding, { field: 'resource.attributes.tenant', operator: 'exists', value })).toBe(true)
  })
})

// SECURITY: a field with an empty segment read a key named '', which the request supplies, so the request steered the
// condition: `deny if resource.attributes.tenant. neq 'acme'` let `{ tenant: { '': 'acme' } }` through. It is
// Indeterminate now, as a `$` reference with an empty segment is, for every operator and whatever the request holds.
describe('a field with an empty segment is Indeterminate, as such a reference is', () => {
  const at = (attributes: IamPrimitives.Attributes): IamRequest.IAccessRequest => ({
    ...REQUEST_BASE,
    resource: { attributes, type: 'post' },
  })
  const requests = [
    at({ tenant: 'acme' }),
    at({ tenant: { '': 'acme' } }),
    at({ '': { tenant: 'acme' }, tenant: { '': 'other' } }),
  ]

  it.each(['resource.attributes.tenant.', 'resource.attributes..tenant', '.resource.attributes.tenant'])(
    '%s throws for every operator, whatever the request holds',
    (field) => {
      const conditions: AccessControl.ICondition[] = [
        { field, operator: 'eq', value: 'acme' },
        { field, operator: 'neq', value: 'acme' },
        { field, operator: 'in', value: ['acme'] },
        { field, operator: 'exists' },
        { field, operator: 'not_exists' },
      ]
      for (const request of requests) {
        for (const condition of conditions) {
          expect(() => evalCondition(request, condition)).toThrow('IAM_CONDITION_OPERAND_TYPE')
        }
      }
    },
  )

  it('a deny written so denies every request, and the allow beside it grants none', () => {
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'p',
      name: 'P',
      rules: [
        { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'a', priority: 1, resources: ['post'] },
        {
          actions: ['read'],
          conditions: { all: [{ field: 'resource.attributes.tenant.', operator: 'neq', value: 'acme' }] },
          effect: 'deny',
          id: 'd',
          priority: 2,
          resources: ['post'],
        },
      ],
    }
    expect(requests.map((request) => evaluate([policy], request, 'deny').allowed)).toEqual([false, false, false])
  })
})

// SECURITY: a list a `$`-reference brings can hold `null` where the app meant "none": Postgres `array_agg` over a LEFT
// JOIN with no rows gives `{NULL}`. `in` then matched a request that lacks the field, so a subject with no tenant read
// every row that has none. Such a reference is refused, as one that resolves to `null` is.
describe('a $-reference that resolves to a list holding null has no operand', () => {
  const at = (subject: IamPrimitives.Attributes, resource: IamPrimitives.Attributes): IamRequest.IAccessRequest => ({
    ...REQUEST_BASE,
    resource: { attributes: resource, type: 'post' },
    subject: { attributes: subject, id: 'u1', roles: [] },
  })
  const tenantIn = (operator: 'in' | 'nin'): AccessControl.ICondition => ({
    field: 'resource.attributes.tenant',
    operator,
    value: '$subject.attributes.tenants',
  })
  const policyOf = (effect: AccessControl.Effect, condition: AccessControl.ICondition): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id: 'p',
    name: 'P',
    rules: [
      ...(effect === 'deny'
        ? [
            {
              actions: ['read'],
              conditions: { all: [] },
              effect: 'allow' as const,
              id: 'a',
              priority: 0,
              resources: ['post'],
            },
          ]
        : []),
      { actions: ['read'], conditions: { all: [condition] }, effect, id: 'r', priority: 1, resources: ['post'] },
    ],
  })

  it.each(['in', 'nin'] as const)('%s throws rather than match a field the request lacks', (operator) => {
    for (const tenants of [[null], ['acme', null]]) {
      expect(() => evalCondition(at({ tenants }, {}), tenantIn(operator))).toThrow('IAM_CONDITION_OPERAND_TYPE')
    }
  })

  it('the overlap form, with null on both sides, throws', () => {
    const condition: AccessControl.ICondition = {
      field: 'subject.attributes.teams',
      operator: 'in',
      value: '$resource.attributes.allowedTeams',
    }
    expect(() => evalCondition(at({ teams: [null] }, { allowedTeams: [null] }), condition)).toThrow(
      'IAM_CONDITION_OPERAND_TYPE',
    )
  })

  it('an allow written with in denies the row with no tenant, and a deny written with nin denies it too', () => {
    const request = at({ tenants: [null] }, {})
    expect({
      allow: evaluate([policyOf('allow', tenantIn('in'))], request, 'deny').allowed,
      deny: evaluate([policyOf('deny', tenantIn('nin'))], request, 'deny').allowed,
    }).toEqual({ allow: false, deny: false })
  })

  it('CONTROL: a literal null in the list is the author testing for it, and still matches', () => {
    expect(
      evalCondition(at({}, {}), { field: 'resource.attributes.tenant', operator: 'in', value: ['acme', null] }),
    ).toBe(true)
  })

  it('CONTROL: a reference list without null still compares both ways', () => {
    expect({
      member: evalCondition(at({ tenants: ['acme'] }, { tenant: 'acme' }), tenantIn('in')),
      missing: evalCondition(at({ tenants: ['acme'] }, {}), tenantIn('in')),
      other: evalCondition(at({ tenants: ['acme'] }, { tenant: 'globex' }), tenantIn('in')),
    }).toEqual({ member: true, missing: false, other: false })
  })
})

// SECURITY: every text starts and ends with `''`, so a prefix a `$`-reference reads from the request that comes back
// empty, as a `homePrefix` column with a `''` default does, matched every path. `eq` and `in` still compare `''` as the
// value it is, as the docs define it.
describe("a $-reference that resolves to '' is no prefix and no suffix", () => {
  const holding = (homePrefix: string): IamRequest.IAccessRequest => ({
    ...REQUEST_BASE,
    resource: { attributes: { path: '/finance/payroll' }, type: 'post' },
    subject: { attributes: { homePrefix }, id: 'u1', roles: [] },
  })
  const under = (operator: 'starts_with' | 'ends_with'): AccessControl.ICondition => ({
    field: 'resource.attributes.path',
    operator,
    value: '$subject.attributes.homePrefix',
  })

  it.each(['starts_with', 'ends_with'] as const)('%s throws rather than match every text', (operator) => {
    expect(() => evalCondition(holding(''), under(operator))).toThrow('IAM_CONDITION_OPERAND_TYPE')
  })

  it('an allow written so grants a subject with an empty prefix nothing', () => {
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'home',
      name: 'home',
      rules: [
        {
          actions: ['read'],
          conditions: { all: [under('starts_with')] },
          effect: 'allow',
          id: 'own-tree',
          priority: 0,
          resources: ['post'],
        },
      ],
    }
    expect({
      empty: evaluate([policy], holding(''), 'deny').allowed,
      other: evaluate([policy], holding('/hr/'), 'deny').allowed,
      own: evaluate([policy], holding('/finance/'), 'deny').allowed,
    }).toEqual({ empty: false, other: false, own: true })
  })

  // `contains` and `not_contains` are list membership, never a search in text, so every text holding `''` gives them
  // nothing to match: a text field is refused whatever the operand, and a list holds `''` or does not.
  it.each(['contains', 'not_contains'] as const)(
    "%s with a reference that brings '' does not search the text",
    (operator) => {
      const cond: AccessControl.ICondition = {
        field: 'resource.attributes.path',
        operator,
        value: '$subject.attributes.homePrefix',
      }
      expect(() => evalCondition(holding(''), cond)).toThrow('IAM_CONDITION_OPERAND_TYPE')
      const tagged = (tags: string[]): IamRequest.IAccessRequest => ({
        ...holding(''),
        resource: { attributes: { path: tags }, type: 'post' },
      })
      expect([evalCondition(tagged(['a', '']), cond), evalCondition(tagged(['a']), cond)]).toEqual(
        operator === 'contains' ? [true, false] : [false, true],
      )
    },
  )

  it("matches refuses any reference as its pattern, '' included", () => {
    const cond: AccessControl.ICondition = {
      field: 'resource.attributes.path',
      operator: 'matches',
      value: '$subject.attributes.homePrefix',
    }
    expect(() => evalCondition(holding(''), cond)).toThrow('IAM_CONDITION_USER_SOURCED_PATTERN')
  })

  it("CONTROL: a literal '' is the author's, and eq still compares a '' a reference brings", () => {
    expect(evalCondition(holding(''), { field: 'resource.attributes.path', operator: 'starts_with', value: '' })).toBe(
      true,
    )
    expect(
      evalCondition(holding(''), {
        field: 'subject.attributes.homePrefix',
        operator: 'eq',
        value: '$subject.attributes.homePrefix',
      }),
    ).toBe(true)
  })
})
