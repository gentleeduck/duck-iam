import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { iamAssertSavablePolicy } from '../../../shared/rows'
import { PolicyBuilder } from '../../builder'
import { detectCatastrophicRegex, MAX_CONDITION_DEPTH } from '../../conditions/conditions.libs'
import { IamEngine } from '../../engine/engine'
import { IamError, metaOf } from '../../errors'
import { evaluatePolicy } from '../../evaluate/evaluate'
import { rolesToPolicy } from '../../rbac/rbac'
import type { AccessControl } from '../../types'
import { parsePolicyRow, parseRoleRow, validatePolicy, validateRole } from '../validate'
import { POLICY_LIMITS } from '../validate.libs'

// Boundary validators return `{ valid: false, issues }`; a throw would reach `admin.import` as a bare `TypeError`.
describe('validatePolicy never throws on a malformed rule row', () => {
  it.each([
    ['a null rule', '{"id":"p","name":"P","algorithm":"deny-overrides","rules":[null],"targets":{"actions":["read"]}}'],
    [
      'a string rule',
      '{"id":"p","name":"P","algorithm":"deny-overrides","rules":["x"],"targets":{"actions":["read"]}}',
    ],
    ['a number rule', '{"id":"p","name":"P","algorithm":"deny-overrides","rules":[7],"targets":{"resources":["a"]}}'],
    ['an array rule', '{"id":"p","name":"P","algorithm":"deny-overrides","rules":[[]],"targets":{"actions":["read"]}}'],
  ])('returns issues for %s', (_label, json) => {
    const result = validatePolicy(JSON.parse(json))
    expect(result.valid).toBe(false)
    expect(result.issues.length).toBeGreaterThan(0)
  })

  it('names an effect that no text can be made of', () => {
    const rule = { actions: ['read'], conditions: { all: [] }, id: 'r', priority: 1, resources: ['post'] }
    const effect = JSON.parse('{ "toString": 1 }')
    const policy = { algorithm: 'deny-overrides', id: 'p', name: 'P', rules: [{ ...rule, effect }] }
    expect(validatePolicy(policy).issues.map(({ code, path }) => `${code} ${path}`)).toEqual([
      'INVALID_EFFECT rules[0].effect',
    ])
  })

  it.each(['actions', 'resources'] as const)('names a hole in the %s of a rule and of the targets', (axis) => {
    const rule = { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'r', priority: 1, resources: ['a'] }
    const policy = {
      algorithm: 'deny-overrides',
      id: 'p',
      name: 'P',
      rules: [{ ...rule, [axis]: new Array(1) }],
      targets: { [axis]: new Array(1) },
    }
    const { issues } = validatePolicy(policy, { actions: ['read'], resources: ['a'] })
    expect(issues.map(({ code, path }) => `${code} ${path}`)).toEqual([
      `INVALID_TYPE rules[0].${axis}[0]`,
      `INVALID_TYPE targets.${axis}[0]`,
    ])
  })

  // `targets.actions: 'read'` already errors as INVALID_TYPE; it must not add one UNREACHABLE_TARGET per character.
  it('does not iterate a non-array target dimension character by character', () => {
    const result = validatePolicy(
      JSON.parse(
        '{"id":"p","name":"P","algorithm":"deny-overrides","targets":{"actions":"read"},' +
          '"rules":[{"id":"r","effect":"allow","priority":1,"actions":["write"],"resources":["post"],"conditions":{"all":[]}}]}',
      ),
    )
    expect(result.valid).toBe(false)
    expect(result.issues.filter((i) => i.code === 'UNREACHABLE_TARGET')).toHaveLength(0)
    expect(result.issues.some((i) => i.code === 'INVALID_TYPE' && i.path === 'targets.actions')).toBe(true)
  })

  // Control: the check still fires on a well-formed policy, so the tests above aren't passing on an inert check.
  it('control: still reports a genuinely unreachable target', () => {
    const result = validatePolicy({
      algorithm: 'deny-overrides',
      id: 'p',
      name: 'P',
      rules: [
        { actions: ['write'], conditions: { all: [] }, effect: 'allow', id: 'r', priority: 1, resources: ['post'] },
      ],
      targets: { actions: ['read'] },
    })
    expect(result.issues.some((i) => i.code === 'UNREACHABLE_TARGET')).toBe(true)
  })
})

/** A permission condition with an unknown operator, which only a contents check catches before evaluation throws. */
const rotten: AccessControl.IRole = JSON.parse(
  '{"id":"rotten","name":"Rotten","permissions":[{"action":"read","resource":"secret",' +
    '"conditions":{"all":[{"field":"subject.id","operator":"BOGUS","value":"u1"}]}}]}',
)

const good: AccessControl.IRole = {
  id: 'good',
  name: 'Good',
  permissions: [{ action: 'read', resource: 'secret' }],
}

describe('validateRole checks permission condition contents', () => {
  it('rejects an unknown operator', () => {
    const result = validateRole(rotten)
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INVALID_OPERATOR')).toBe(true)
  })

  it('rejects a condition with no field', () => {
    const role = JSON.parse(
      '{"id":"r","name":"R","permissions":[{"action":"read","resource":"s","conditions":{"all":[{"operator":"eq","value":1}]}}]}',
    )
    expect(validateRole(role).valid).toBe(false)
  })

  // Controls: a well-formed condition and an absent one must still pass.
  it('accepts a well-formed condition and an absent one', () => {
    expect(
      validateRole({
        id: 'r',
        name: 'R',
        permissions: [
          {
            action: 'read',
            conditions: { all: [{ field: 'subject.id', operator: 'eq', value: 'u1' }] },
            resource: 's',
          },
        ],
      }).valid,
    ).toBe(true)
    expect(validateRole(good).valid).toBe(true)
  })

  it('is refused by the validated write API', async () => {
    const adapter = new IamMemoryAdapter({ roles: [] })
    const engine = new IamEngine({ adapter, cacheTTL: 0 })
    await expect(engine.admin.saveRole(rotten)).rejects.toThrow()
    expect(await adapter.listRoles()).toHaveLength(0)
  })
})

// NOTE: a throwing rule in the allow-only `__rbac__` union abstains (`rulesAbstainOnThrow`), so `good` keeps its grant.
// That is safe only there: an authored policy still fails closed at whole-policy scope.
describe('residual: a throwing role permission no longer splits the two modes', () => {
  async function can(mode: 'development' | 'production') {
    const adapter = new IamMemoryAdapter({ assignments: { u1: ['rotten', 'good'] }, roles: [rotten, good] })
    const engine = new IamEngine({ adapter, cacheTTL: 0, hooks: { onPolicyError: vi.fn() }, mode })
    return await engine.can('u1', 'read', { attributes: {}, type: 'secret' })
  }

  it('both modes keep the unrelated grant', async () => {
    expect(await can('production')).toBe(true)
    expect(await can('development')).toBe(true)
  })

  // Abstaining still reports the throw. Tested on `evaluatePolicy` because `engine.can` answers `good`'s unconditional
  // grant from the mask bit without reaching the throwing group.
  it('hands the throw to the error handler before abstaining', () => {
    const seen: Error[] = []
    const decision = evaluatePolicy(
      rolesToPolicy([rotten, good], 'flat'),
      {
        action: 'read',
        resource: { attributes: {}, type: 'secret' },
        subject: { attributes: {}, id: 'u1', roles: ['rotten', 'good'] },
      },
      'deny',
      undefined,
      (err) => seen.push(err),
    )
    expect(decision.allowed).toBe(true)
    expect(decision.rule?.id).toBe('__rbac__#1')
    expect(seen).toHaveLength(1)
    expect(
      metaOf(seen[0] as IamError<'IAM_CONDITION_OPERATOR_UNKNOWN'>, 'IAM_CONDITION_OPERATOR_UNKNOWN').operator,
    ).toBe('BOGUS')
  })
})

// `validateRole` must agree with what the evaluator matches for a permission condition, whatever its group key.
describe('permission condition depth matches what the evaluator accepts', () => {
  /** A group nested `levels` deep under `key`, with one leaf at the bottom. */
  function nest(key: 'all' | 'any', levels: number): unknown {
    let node: unknown = { [key]: [{ field: 'subject.id', operator: 'eq', value: 'u1' }] }
    for (let i = 1; i < levels; i++) node = { [key]: [node] }
    return node
  }

  async function grants(conditions: unknown): Promise<boolean> {
    const role = JSON.parse(
      JSON.stringify({ id: 'r', name: 'R', permissions: [{ action: 'read', conditions, resource: 'secret' }] }),
    )
    const adapter = new IamMemoryAdapter({ assignments: { u1: ['r'] }, roles: [role] })
    // Pinned to development (the default is production): `validateRole` is written against the development evaluator.
    const engine = new IamEngine({ adapter, cacheTTL: 0, hooks: { onPolicyError: vi.fn() }, mode: 'development' })
    return await engine.can('u1', 'read', { attributes: {}, type: 'secret' })
  }

  it.each(['all', 'any'] as const)('for a %s group at and past the boundary', async (key) => {
    for (const levels of [MAX_CONDITION_DEPTH - 2, MAX_CONDITION_DEPTH - 1, MAX_CONDITION_DEPTH]) {
      const conditions = nest(key, levels)
      const role = JSON.parse(
        JSON.stringify({ id: 'r', name: 'R', permissions: [{ action: 'read', conditions, resource: 'secret' }] }),
      )
      expect(validateRole(role).valid, `${key} @ ${levels}`).toBe(await grants(conditions))
    }
  })
})

// The screen takes up to a millisecond a pattern, so one policy of 1,300 patterns cost a second of CPU on every
// validator call, a read of an adapter that parses its rows included.
describe('validatePolicy() screens at most POLICY_LIMITS.matchesPerPolicy patterns', () => {
  const policyOf = (count: number): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id: 'p',
    name: 'p',
    rules: [
      {
        actions: ['read'],
        conditions: {
          any: Array.from({ length: count }, (_, i) => ({
            field: 'environment.userAgent',
            operator: 'matches' as const,
            value: `^agent-${i}$`,
          })),
        },
        effect: 'deny',
        id: 'r',
        priority: 1,
        resources: ['post'],
      },
    ],
  })

  it('refuses one past it, once', () => {
    const limits = validatePolicy(policyOf(POLICY_LIMITS.matchesPerPolicy + 5)).issues.filter(
      (issue) => issue.code === 'LIMIT_EXCEEDED',
    )
    expect(limits).toEqual([
      expect.objectContaining({
        path: `rules[0].conditions.any[${POLICY_LIMITS.matchesPerPolicy}].value`,
        type: 'error',
      }),
    ])
  })

  it('takes as many as it allows', () => {
    expect(validatePolicy(policyOf(POLICY_LIMITS.matchesPerPolicy)).valid).toBe(true)
  })

  it('counts the patterns of a role the same way', () => {
    const role = {
      id: 'r',
      name: 'r',
      permissions: [
        {
          action: 'read',
          conditions: policyOf(POLICY_LIMITS.matchesPerPolicy + 1).rules[0]!.conditions,
          resource: 'post',
        },
      ],
    }
    expect(validateRole(role).issues.map((issue) => issue.code)).toContain('LIMIT_EXCEEDED')
  })
})

// The limits on the patterns of one policy are new in this release. A stored row past one was read by 6.0.0, so it
// is still read, and a save still refuses it.
describe('a stored row past the pattern limits of one policy', () => {
  const leafOf = (value: string) => ({ field: 'environment.userAgent', operator: 'matches' as const, value })
  const policyOf = (values: readonly string[]): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id: 'p',
    name: 'p',
    rules: [
      {
        actions: ['read'],
        conditions: { any: values.map(leafOf) },
        effect: 'deny',
        id: 'r',
        priority: 1,
        resources: ['post'],
      },
    ],
  })
  const many = Array.from({ length: POLICY_LIMITS.matchesPerPolicy + 44 }, (_, i) => `^agent-${i}$`)

  it.each([
    ['too many patterns', many],
    ['patterns that take too many steps together', ['foo.*bar.*baz', 'qux.*bar.*baz']],
  ])('is read with %s', (_, values) => {
    const row = policyOf(values)
    expect(validatePolicy(row).valid).toBe(false)
    expect(parsePolicyRow(row)).toBe(row)
    expect(() => iamAssertSavablePolicy('memory', row)).toThrow('IAM_VALIDATION_FAILED')
  })

  it('is not read when a pattern past the count is one a save refused before', () => {
    const values = [...many]
    values[POLICY_LIMITS.matchesPerPolicy + 20] = '(a+)+$'
    expect(parsePolicyRow(policyOf(values))).toBeNull()
  })

  it('is read for a role, and refused by build()', () => {
    const role = {
      id: 'r',
      name: 'r',
      permissions: [{ action: 'read', conditions: { any: many.map(leafOf) }, resource: 'post' }],
    }
    expect(parseRoleRow(role)).toBe(role)
    const build = () =>
      new PolicyBuilder('p')
        .name('p')
        .rule('r', (r) =>
          r
            .deny()
            .on('read')
            .of('post')
            .when((w) => many.reduce((group, value) => group.matches('environment.userAgent', value), w)),
        )
        .build()
    expect(build).toThrow('IAM_VALIDATION_FAILED')
  })

  it('says nothing about splitting it', () => {
    for (const values of [many, ['foo.*bar.*baz', 'qux.*bar.*baz']]) {
      for (const issue of validatePolicy(policyOf(values)).issues) expect(issue.message).not.toMatch(/split/)
    }
  })
})

// One check runs every pattern a policy holds on the same value. Each under the limit alone, two patterns near it
// cost twice what one may, and ten a second of CPU on every check.
describe('the patterns of one policy share one step budget in validatePolicy()', () => {
  const NEAR_THE_LIMIT = 'foo.*bar.*baz'
  const policyOf = (...patterns: string[]): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id: 'p',
    name: 'p',
    rules: [
      {
        actions: ['read'],
        conditions: {
          any: patterns.map((value) => ({ field: 'environment.userAgent', operator: 'matches' as const, value })),
        },
        effect: 'deny',
        id: 'r',
        priority: 1,
        resources: ['post'],
      },
    ],
  })

  it('takes one pattern near the limit', () => {
    expect(detectCatastrophicRegex(NEAR_THE_LIMIT)).toEqual({ safe: true })
    expect(validatePolicy(policyOf(NEAR_THE_LIMIT, '^curl')).valid).toBe(true)
  })

  it('refuses two, the same one twice included, since each leaf runs', () => {
    for (const second of [NEAR_THE_LIMIT, 'qux.*bar.*baz']) {
      const limits = validatePolicy(policyOf(NEAR_THE_LIMIT, second)).issues.filter(
        (issue) => issue.code === 'LIMIT_EXCEEDED',
      )
      expect(limits).toEqual([expect.objectContaining({ path: 'rules[0].conditions.any[1].value', type: 'error' })])
    }
  })

  it('gives each policy a budget of its own', () => {
    expect(validatePolicy(policyOf(NEAR_THE_LIMIT)).valid).toBe(true)
    expect(validatePolicy(policyOf(NEAR_THE_LIMIT)).valid).toBe(true)
  })
})

// The guard on one pattern adds what compiling it costs to the steps it takes; the budget of a policy adds the same.
describe('the step budget of a policy counts what compiling its patterns costs', () => {
  // Few steps to run, many ways for V8 to look ahead when it compiles: about 141 million in all.
  const SLOW_TO_COMPILE = '(?:a|b|c|d|e){8}'
  const policyOf = (count: number): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id: 'p',
    name: 'p',
    rules: [
      {
        actions: ['read'],
        conditions: {
          any: Array.from({ length: count }, () => ({
            field: 'environment.userAgent',
            operator: 'matches' as const,
            value: SLOW_TO_COMPILE,
          })),
        },
        effect: 'deny',
        id: 'r',
        priority: 1,
        resources: ['post'],
      },
    ],
  })

  it('takes three, and refuses four', () => {
    expect(detectCatastrophicRegex(SLOW_TO_COMPILE)).toEqual({ safe: true })
    expect(validatePolicy(policyOf(3)).valid).toBe(true)
    expect(validatePolicy(policyOf(4)).issues).toEqual([
      expect.objectContaining({ code: 'LIMIT_EXCEEDED', path: 'rules[0].conditions.any[3].value' }),
    ])
  })
})
