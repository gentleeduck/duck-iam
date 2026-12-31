// Unknown keys and multi-key condition groups are errors, as in `POLICY_JSON_SCHEMA`: a misspelled key is a
// restriction the engine never applies.
import { describe, expect, it } from 'vitest'
import { PolicyBuilder } from '../../builder'
import { evalConditionGroup } from '../../conditions/conditions'
import { hasIamErrorCode } from '../../errors'
import type { IamRequest } from '../../types'
import { parsePolicyRow, parseRoleRow, validatePolicy, validateRole } from '../validate'

function basePolicy(): Record<string, unknown> {
  return {
    algorithm: 'first-match',
    id: 'p',
    name: 'p',
    rules: [
      {
        actions: ['read'],
        conditions: { all: [{ field: 'subject.id', operator: 'eq', value: 'u1' }] },
        effect: 'allow',
        id: 'r',
        priority: 1,
        resources: ['post'],
      },
    ],
  }
}

function issuesFor(policy: unknown): { code: string; path?: string }[] {
  return validatePolicy(policy).issues.map((i) => ({ code: i.code, path: i.path }))
}

const request: IamRequest.IAccessRequest = {
  action: 'read',
  environment: {},
  resource: { attributes: {}, type: 'post' },
  subject: { attributes: {}, id: 'u1', roles: [] },
}

describe('unknown fields', () => {
  it.each([
    ['on the policy', { ...basePolicy(), tenant: 'acme' }, 'tenant'],
    ['a misspelled targets', { ...basePolicy(), target: { actions: ['read'] } }, 'target'],
    ['on targets', { ...basePolicy(), targets: { action: ['read'] } }, 'targets.action'],
    [
      'on a rule',
      {
        ...basePolicy(),
        rules: [
          {
            actions: ['read'],
            conditions: { all: [] },
            effect: 'allow',
            id: 'r',
            invert: true,
            priority: 1,
            resources: ['post'],
          },
        ],
      },
      'rules[0].invert',
    ],
    [
      'on a leaf condition',
      {
        ...basePolicy(),
        rules: [
          {
            actions: ['read'],
            conditions: { all: [{ field: 'subject.id', negate: true, operator: 'eq', value: 'u1' }] },
            effect: 'allow',
            id: 'r',
            priority: 1,
            resources: ['post'],
          },
        ],
      },
      'rules[0].conditions.all[0].negate',
    ],
    [
      'on a condition group',
      {
        ...basePolicy(),
        rules: [
          {
            actions: ['read'],
            conditions: { all: [], mode: 'strict' },
            effect: 'allow',
            id: 'r',
            priority: 1,
            resources: ['post'],
          },
        ],
      },
      'rules[0].conditions.mode',
    ],
  ])('are an error %s', (_label, policy, path) => {
    expect(issuesFor(policy)).toContainEqual({ code: 'UNKNOWN_FIELD', path })
    expect(validatePolicy(policy).valid).toBe(false)
  })

  it('parsePolicyRow drops a row carrying one', () => {
    expect(parsePolicyRow({ ...basePolicy(), tenant: 'acme' })).toBeNull()
  })

  // Control: the correctly spelled key is accepted, so the errors above are about spelling.
  it('control: the same policy with the key spelled correctly is valid', () => {
    expect(validatePolicy({ ...basePolicy(), targets: { actions: ['read'] } }).valid).toBe(true)
  })

  // The builders emit every optional slot; `JSON.stringify` drops the `undefined` ones before any store sees them.
  it('a key explicitly set to undefined is not an unknown field', () => {
    expect(validatePolicy({ ...basePolicy(), tenant: undefined }).valid).toBe(true)
  })

  it('PolicyBuilder output still validates', () => {
    expect(() =>
      new PolicyBuilder('p')
        .desc('d')
        .version(1)
        .rule('r', (r) => r.on('read').of('post').meta({ owner: 'team' }))
        .build(),
    ).not.toThrow()
  })
})

describe('a condition group carrying more than one key', () => {
  const twoKeys = {
    ...basePolicy(),
    rules: [
      {
        actions: ['read'],
        conditions: { all: [], any: [{ field: 'subject.id', operator: 'eq', value: 'nobody' }] },
        effect: 'allow',
        id: 'r',
        priority: 1,
        resources: ['post'],
      },
    ],
  }

  it('is an error naming both keys', () => {
    const issue = validatePolicy(twoKeys).issues.find((i) => i.code === 'INVALID_CONDITION')
    expect(issue?.message).toContain('all and any')
    expect(validatePolicy(twoKeys).valid).toBe(false)
  })

  // An error, not a warning: `any` here would deny, and reading `all` alone would allow. The evaluator refuses it too.
  it('and the evaluator refuses it rather than read the first key', () => {
    const group = JSON.parse('{"all":[],"any":[{"field":"subject.id","operator":"eq","value":"nobody"}]}')
    expect(() => evalConditionGroup(request, group, 0)).toThrow('IAM_CONDITION_GROUP_INVALID')
    expect(
      evalConditionGroup(request, JSON.parse('{"any":[{"field":"subject.id","operator":"eq","value":"nobody"}]}'), 0),
    ).toBe(false)
  })

  it('still accepts each key on its own', () => {
    for (const key of ['all', 'any', 'none']) {
      const policy = {
        ...basePolicy(),
        rules: [
          {
            actions: ['read'],
            conditions: JSON.parse(`{"${key}":[]}`),
            effect: 'allow',
            id: 'r',
            priority: 1,
            resources: ['post'],
          },
        ],
      }
      expect(validatePolicy(policy).valid).toBe(true)
    }
  })
})

/** Whether the evaluator refuses `conditions` as a shape it cannot read. Any other error fails the test. */
function evaluatorRefuses(conditions: unknown): boolean {
  try {
    evalConditionGroup(request, conditions as never, 0)
    return false
  } catch (err) {
    if (hasIamErrorCode(err, 'IAM_CONDITION_GROUP_INVALID')) return true
    throw err
  }
}

const leaf = { field: 'subject.id', operator: 'eq', value: 'u1' }

// SECURITY: a shape the validators refuse used to reach the engine through a seed or an adapter of one's own, and the
// engine read part of it. Each side must refuse exactly what the other refuses.
describe('the evaluator refuses the group shapes the validator refuses, and reads the ones it accepts', () => {
  it.each([
    ['all and any', { all: [], any: [leaf] }, true],
    ['none before all', { none: [leaf], all: [] }, true],
    ['all three', { all: [], any: [], none: [] }, true],
    ['a second key holding undefined', { all: [leaf], any: undefined }, false],
    ['an unknown key beside the one key', { all: [], mode: 'strict' }, true],
    ['a typo of a second key', { all: [leaf], nnone: [leaf] }, true],
    ['a leaf carrying all', { all: [{ ...leaf, all: [] }] }, true],
    ['a leaf carrying none', { any: [{ ...leaf, none: [leaf] }] }, true],
    ['a leaf carrying a typo of a group key', { all: [{ ...leaf, nnone: [leaf] }] }, true],
    ['a leaf carrying an unknown key', { any: [{ ...leaf, note: 'u1 only' }] }, true],
    ['a leaf whose unknown key holds undefined', { any: [{ ...leaf, note: undefined }] }, false],
    ['one key', { all: [leaf] }, false],
    ['an unknown key holding undefined', { all: [leaf], mode: undefined }, false],
    ['a leaf whose group key holds undefined', { any: [{ ...leaf, all: undefined }] }, false],
  ])('%s', (_label, conditions, refused) => {
    const policy = { ...basePolicy(), rules: [{ ...firstRule(), conditions }] }
    expect(validatePolicy(policy).valid).toBe(!refused)
    expect(evaluatorRefuses(conditions)).toBe(refused)
  })
})

function firstRule(): Record<string, unknown> {
  const [rule] = basePolicy().rules as Record<string, unknown>[]
  return { ...rule }
}

// A role key the engine does not read is a restriction never applied: `effect: 'deny'` on a permission granted it,
// a misspelt `conditions` made it unconditional and a misspelt `scope` made it global.
describe('validateRole() refuses a key a role or a permission does not have', () => {
  const grant = { action: 'delete', resource: 'post' }
  it.each([
    ['a permission effect', { permissions: [{ ...grant, effect: 'deny' }] }, 'permissions[0].effect'],
    [
      'a misspelt permission condition',
      { permissions: [{ ...grant, condition: { all: [] } }] },
      'permissions[0].condition',
    ],
    ['a misspelt permission scope', { permissions: [{ ...grant, scopes: ['org-1'] }] }, 'permissions[0].scopes'],
    ['a misspelt role scope', { permissions: [grant], scopes: 'org-1' }, 'scopes'],
    ['a misspelt role inherits', { inherit: ['viewer'], permissions: [grant] }, 'inherit'],
  ])('%s', (_, fields, path) => {
    const row = { id: 'moderator', name: 'Moderator', ...fields }
    expect(validateRole(row).issues).toContainEqual(
      expect.objectContaining({ code: 'UNKNOWN_FIELD', path, type: 'error' }),
    )
    expect(parseRoleRow(row)).toBeNull()
  })

  it('takes every key a role and a permission have', () => {
    const row = {
      description: 'd',
      id: 'moderator',
      inherits: ['viewer'],
      metadata: { team: 'x' },
      name: 'Moderator',
      permissions: [{ action: 'delete', conditions: { all: [] }, resource: 'post', scope: 'org-1' }],
      scope: 'org-1',
    }
    expect(validateRole(row)).toEqual({ issues: [], valid: true })
  })
})
