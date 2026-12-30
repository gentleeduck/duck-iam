import { describe, expect, it, vi } from 'vitest'
import { IamHttpAdapter } from '../../../adapters/http'
import { EMPTY_ROUND_REASON } from '../../conditions/conditions.libs'
import { IamEngine } from '../../engine'
import { parsePolicyRow, parseRoleRow, validatePolicy, validateRole } from '../index'

const validPolicy = {
  algorithm: 'deny-overrides',
  id: 'p1',
  name: 'P1',
  rules: [
    {
      actions: ['read'],
      conditions: { all: [] },
      effect: 'allow',
      id: 'r1',
      priority: 10,
      resources: ['post'],
    },
  ],
}

const validRole = { id: 'viewer', name: 'Viewer', permissions: [] }

describe('parsePolicyRow()', () => {
  it('returns the row itself when the policy validates', () => {
    const parsed = parsePolicyRow(validPolicy)
    expect(parsed).toBe(validPolicy)
  })

  it.each([
    ['null', null],
    ['an array', []],
    ['a string', 'p1'],
    ['a number', 42],
  ])('returns null for %s', (_label, raw) => {
    expect(parsePolicyRow(raw)).toBeNull()
  })

  it('returns null when a required field is missing', () => {
    const { rules: _rules, ...noRules } = validPolicy
    expect(parsePolicyRow(noRules)).toBeNull()
    expect(parsePolicyRow({ ...validPolicy, id: '' })).toBeNull()
    expect(parsePolicyRow({ ...validPolicy, algorithm: 'nope' })).toBeNull()
  })

  it('still returns the row when validation only produced warnings', () => {
    const broad = {
      ...validPolicy,
      rules: [{ ...validPolicy.rules[0], actions: ['*'], resources: ['*'] }],
    }
    expect(validatePolicy(broad).issues.some((i) => i.code === 'BROAD_ALLOW')).toBe(true)
    expect(parsePolicyRow(broad)).toBe(broad)
  })
})

describe('parseRoleRow()', () => {
  it('returns the row itself when the role validates', () => {
    expect(parseRoleRow(validRole)).toBe(validRole)
  })

  it.each([
    ['null', null],
    ['an array', []],
    ['a string', 'viewer'],
  ])('returns null for %s', (_label, raw) => {
    expect(parseRoleRow(raw)).toBeNull()
  })

  it('returns null when id is empty or permissions are missing', () => {
    expect(parseRoleRow({ id: '', permissions: [] })).toBeNull()
    expect(parseRoleRow({ id: 'viewer' })).toBeNull()
    expect(parseRoleRow({ id: 'viewer', inherits: 'admin', permissions: [] })).toBeNull()
  })
})

describe('validateRole() - optional inherits', () => {
  it('treats null inherits as absent', () => {
    const r = validateRole({ id: 'viewer', inherits: null, name: 'Viewer', permissions: [] })
    expect(r.valid).toBe(true)
    expect(r.issues).toEqual([])
  })

  it('accepts an empty inherits array', () => {
    expect(validateRole({ id: 'viewer', inherits: [], name: 'Viewer', permissions: [] }).valid).toBe(true)
  })
})

describe('validatePolicy() - numeric and malformed boundaries', () => {
  const withRule = (overrides: Record<string, unknown>) => ({
    ...validPolicy,
    rules: [{ ...validPolicy.rules[0], ...overrides }],
  })

  it.each([
    ['NaN', Number.NaN],
    ['Infinity', Number.POSITIVE_INFINITY],
    ['-Infinity', Number.NEGATIVE_INFINITY],
  ])('rejects a %s rule priority, which would break priority ranking', (_label, priority) => {
    const result = validatePolicy(withRule({ priority }))
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INVALID_TYPE' && i.path === 'rules[0].priority')).toBe(true)
  })

  it.each([
    ['zero', 0],
    ['a negative integer', -5],
    ['a float', 1.5],
  ])('accepts %s as a rule priority', (_label, priority) => {
    expect(validatePolicy(withRule({ priority })).valid).toBe(true)
  })

  it('rejects a missing priority rather than defaulting it', () => {
    const { priority: _priority, ...noPriority } = validPolicy.rules[0]!
    const result = validatePolicy({ ...validPolicy, rules: [noPriority] })
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.path === 'rules[0].priority')).toBe(true)
  })

  it('rejects a null rule entry', () => {
    const result = validatePolicy({ ...validPolicy, rules: [null] })
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INVALID_RULE' && i.path === 'rules[0]')).toBe(true)
  })

  it('accepts a policy with an empty rules array', () => {
    expect(validatePolicy({ ...validPolicy, rules: [] }).valid).toBe(true)
  })

  it('rejects null targets, which IPolicy does not allow', () => {
    const result = validatePolicy({ ...validPolicy, targets: null })
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INVALID_TYPE' && i.path === 'targets')).toBe(true)
  })

  it('rejects an array as targets', () => {
    const result = validatePolicy({ ...validPolicy, targets: [] })
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INVALID_TYPE' && i.path === 'targets')).toBe(true)
  })
})

describe('validatePolicy() - malformed conditions', () => {
  const withCondition = (condition: unknown) => ({
    ...validPolicy,
    rules: [{ ...validPolicy.rules[0], conditions: { all: [condition] } }],
  })

  it.each([
    ['an empty string', ''],
    ['a number', 7],
    ['null', null],
  ])('rejects a condition field that is %s', (_label, field) => {
    const result = validatePolicy(withCondition({ field, operator: 'eq', value: 'x' }))
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'MISSING_FIELD' || i.code === 'INVALID_CONDITION')).toBe(true)
  })

  it('rejects a condition whose operator is missing', () => {
    const result = validatePolicy(withCondition({ field: 'subject.id', value: 'x' }))
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INVALID_OPERATOR')).toBe(true)
  })

  it.each([
    ['a string', 'nope'],
    ['null', null],
    ['a number', 3],
  ])('rejects a condition item that is %s', (_label, item) => {
    const result = validatePolicy(withCondition(item))
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INVALID_CONDITION')).toBe(true)
  })

  it('rejects a group key whose value is not an array', () => {
    const result = validatePolicy({
      ...validPolicy,
      rules: [{ ...validPolicy.rules[0], conditions: { all: 'everything' } }],
    })
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INVALID_CONDITION' && i.path === 'rules[0].conditions.all')).toBe(true)
  })

  it('rejects a conditions object with no all/any/none key', () => {
    const result = validatePolicy({
      ...validPolicy,
      rules: [{ ...validPolicy.rules[0], conditions: { some: [] } }],
    })
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INVALID_CONDITION')).toBe(true)
  })

  it('accepts "any" and "none" groups alongside "all"', () => {
    for (const key of ['all', 'any', 'none']) {
      const result = validatePolicy({
        ...validPolicy,
        rules: [
          {
            ...validPolicy.rules[0],
            conditions: { [key]: [{ field: 'subject.id', operator: 'eq', value: 'u1' }] },
          },
        ],
      })
      expect(result.valid).toBe(true)
    }
  })
})

// SECURITY: an adapter throws for a stored row it cannot read, and that denies every check for everyone until the row is
// fixed. A pattern 6.0.0 accepted and this release refuses is refused again where it is evaluated, so the row is read
// and its policy denies where it would have used it. A write still refuses it.
describe('a stored row that holds only what this release newly refuses is still read', () => {
  const misread = String.raw`^(?i:admin|[a-z]+-ops)$`
  const holding = (value: string) => ({
    ...validPolicy,
    rules: [
      {
        ...validPolicy.rules[0],
        conditions: { all: [{ field: 'subject.attributes.team', operator: 'matches', value }] },
      },
    ],
  })
  const roleHolding = (value: string) => ({
    ...validRole,
    permissions: [
      {
        action: 'read',
        conditions: { all: [{ field: 'subject.attributes.team', operator: 'matches', value }] },
        resource: 'post',
      },
    ],
  })

  // A group of one branch too, which 6.0.0 and the first fix of the misreading accepted.
  const oneBranch = String.raw`^(?i:admin)$`

  /** Whether this runtime's `RegExp` reads a modifier group such as `(?i:x)`. Node 22, which CI runs, refuses one. */
  const READS_MODIFIERS = ((): boolean => {
    const group = '(?i:x)'
    try {
      return new RegExp(group).test('X')
    } catch {
      return false
    }
  })()

  it.runIf(READS_MODIFIERS)('validatePolicy and validateRole refuse it, naming the rewrite', () => {
    for (const value of [misread, oneBranch]) {
      for (const result of [validatePolicy(holding(value)), validateRole(roleHolding(value))]) {
        expect(result.valid).toBe(false)
        expect(result.issues).toEqual([
          expect.objectContaining({
            code: 'ERR_REGEX_CATASTROPHIC',
            message: expect.stringContaining('write both cases out, as `^[Aa][Dd][Mm][Ii][Nn]$`'),
          }),
        ])
      }
    }
  })

  it.runIf(READS_MODIFIERS)('parsePolicyRow and parseRoleRow read it', () => {
    for (const value of [misread, oneBranch]) {
      const policy = holding(value)
      const role = roleHolding(value)
      expect(parsePolicyRow(policy)).toBe(policy)
      expect(parseRoleRow(role)).toBe(role)
    }
  })

  it.skipIf(READS_MODIFIERS)('where RegExp reads no modifier group, it does not compile, so it is not read', () => {
    for (const value of [misread, oneBranch]) {
      for (const result of [validatePolicy(holding(value)), validateRole(roleHolding(value))]) {
        expect(result.issues.map((issue) => issue.code)).toEqual(['ERR_REGEX_INVALID'])
      }
      expect(parsePolicyRow(holding(value))).toBeNull()
      expect(parseRoleRow(roleHolding(value))).toBeNull()
    }
  })

  it('CONTROL: a row that also holds what 6.0.0 refused is still not read', () => {
    expect(parsePolicyRow(holding('(a+)+'))).toBeNull()
    expect(parseRoleRow(roleHolding('(a+)+'))).toBeNull()
    const both = holding(misread)
    both.rules[0] = { ...both.rules[0], priority: Number.NaN } as never
    expect(parsePolicyRow(both)).toBeNull()
  })

  // Refused for what it costs on Bun alone, where a round that reads nothing makes each step about 8 times as slow.
  const slowOnBun = String.raw`(?:a?){6}[a-z]+[a-z]$`

  it('validatePolicy and validateRole refuse a pattern slow only on Bun, naming the rewrite', () => {
    for (const result of [validatePolicy(holding(slowOnBun)), validateRole(roleHolding(slowOnBun))]) {
      expect(result.valid).toBe(false)
      expect(result.issues).toEqual([
        expect.objectContaining({
          code: 'ERR_REGEX_CATASTROPHIC',
          message: `Condition "matches" pattern rejected: ${EMPTY_ROUND_REASON}`,
        }),
      ])
    }
  })

  it('parsePolicyRow and parseRoleRow read a pattern slow only on Bun', () => {
    const policy = holding(slowOnBun)
    const role = roleHolding(slowOnBun)
    expect(parsePolicyRow(policy)).toBe(policy)
    expect(parseRoleRow(role)).toBe(role)
  })

  it('CONTROL: such a pattern that is also slow to compile everywhere is still not read', () => {
    const slowToCompile = `${slowOnBun}b?c?d?e?f?g?h?i?j?k?l?m?n?o?p?q?r?s?t?u?v?w?`
    expect(parsePolicyRow(holding(slowToCompile))).toBeNull()
    expect(parseRoleRow(roleHolding(slowToCompile))).toBeNull()
  })
})

// SECURITY: an adapter that cannot read a stored row throws, and every check then denies, for everyone. A pattern 6.0.0
// stored and this release refuses only for its cost on Bun must leave the rest of the store working.
describe('a store that holds a pattern slow only on Bun', () => {
  const post = { attributes: {}, id: 'p1', type: 'post' }
  const base = {
    algorithm: 'deny-overrides',
    id: 'base',
    name: 'Base',
    rules: [
      {
        actions: ['read', 'delete'],
        conditions: { all: [] },
        effect: 'allow',
        id: 'everyone',
        priority: 0,
        resources: ['post'],
      },
    ],
  }
  const guard = {
    algorithm: 'deny-overrides',
    id: 'guard',
    name: 'Guard',
    rules: [
      {
        actions: ['delete'],
        conditions: {
          all: [{ field: 'subject.attributes.team', operator: 'matches', value: String.raw`(?:a?){6}[a-z]+[a-z]$` }],
        },
        effect: 'deny',
        id: 'team',
        priority: 0,
        resources: ['post'],
      },
    ],
  }
  const answers: Record<string, unknown> = {
    '/policies': [base, guard],
    '/roles': [],
    '/subjects/alice/attributes': { team: 'writers' },
    '/subjects/alice/roles': [],
    '/subjects/alice/scoped-roles': [],
  }

  it('is read, and only the condition on the pattern is Indeterminate', async () => {
    const fetch = vi.fn(
      async (url: string) => new Response(JSON.stringify(answers[new URL(url).pathname] ?? null), { status: 200 }),
    ) as unknown as typeof globalThis.fetch
    const errors: unknown[] = []
    const adapter = new IamHttpAdapter({ baseUrl: 'https://api.example.com', fetch, retries: 0 })
    const engine = new IamEngine({ adapter, cacheTTL: 0, hooks: { onError: (err) => void errors.push(err) } })
    await expect(adapter.listPolicies()).resolves.toHaveLength(2)
    // The rest of the store still answers: the read the base policy allows goes through.
    expect(await engine.can('alice', 'read', post)).toBe(true)
    // The deny on the refused pattern cannot be decided, so it denies.
    expect(await engine.can('alice', 'delete', post)).toBe(false)
    expect(errors).toEqual([])
  })
})
