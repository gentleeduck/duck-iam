import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { type IamError, metaOf, throwIamError } from '../../errors'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'

// A table that cannot be compiled fails closed and is reported.
const rolesOf = (n: number): AccessControl.IRole[] =>
  Array.from({ length: n }, (_, i) => ({
    id: `role-${i}`,
    name: `Role ${i}`,
    permissions: [{ action: 'read', resource: 'post' }],
  }))

const spyError = () => vi.spyOn(console, 'error').mockImplementation(() => {})

const CANNOT_USE =
  '[@gentleduck/iam:engine] the stored policies and roles cannot be used; every request will be denied until this is fixed. '

describe('a compile failure fails closed and is reported', () => {
  // `rules` missing: impossible by type but possible from a stored row, which is what the cast manufactures.
  const malformed = (): AccessControl.IPolicy[] => [
    { algorithm: 'deny-overrides', id: 'bad', name: 'bad' } as unknown as AccessControl.IPolicy,
  ]

  const brokenEngine = (hooks?: { onPolicyError?: (err: Error, policyId: string) => void }) =>
    new IamEngine({
      adapter: new IamMemoryAdapter({ assignments: { u1: ['role-0'] }, policies: malformed(), roles: rolesOf(1) }),
      hooks,
      mode: 'production',
    })

  it('denies rather than falling back to the interpreter', async () => {
    const error = spyError()
    try {
      expect(await brokenEngine().can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
    } finally {
      error.mockRestore()
    }
  })

  it('names the offending policy through onPolicyError', async () => {
    const error = spyError()
    const seen: Array<{ id: string; err: Error }> = []
    try {
      await brokenEngine({ onPolicyError: (err, id) => seen.push({ id, err }) }).can('u1', 'read', {
        attributes: {},
        type: 'post',
      })
      expect(seen).toHaveLength(1)
      expect(seen[0]?.id).toBe('bad')
      expect(metaOf(seen[0]?.err as IamError<'IAM_POLICY_COMPILE_FAILED'>, 'IAM_POLICY_COMPILE_FAILED').detail).toBe(
        '`rules` is missing or not an array',
      )
    } finally {
      error.mockRestore()
    }
  })

  it.each([
    [
      'a rule with no `actions`',
      { conditions: { all: [] }, effect: 'allow', id: 'r1', priority: 0, resources: ['post'] },
      'rule "r1": `actions` is not an array',
    ],
    [
      'a rule with no `resources`',
      { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'r1', priority: 0 },
      'rule "r1": `resources` is not an array',
    ],
    ['a rule that is not an object at all', null, 'rule at index 0 is not an object'],
  ])('names the policy and the rule for %s', async (_label, rule, expected) => {
    const error = spyError()
    const seen: Array<{ id: string; err: Error }> = []
    try {
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({
          assignments: { u1: ['role-0'] },
          policies: [
            { algorithm: 'deny-overrides', id: 'bad', name: 'bad', rules: [rule] } as unknown as AccessControl.IPolicy,
          ],
          roles: rolesOf(1),
        }),
        hooks: {
          onPolicyError: (err, id) => {
            seen.push({ id, err })
          },
        },
        mode: 'production',
      })
      expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
      expect(seen[0]?.id).toBe('bad')
      expect(metaOf(seen[0]?.err as IamError<'IAM_POLICY_COMPILE_FAILED'>, 'IAM_POLICY_COMPILE_FAILED').detail).toBe(
        expected,
      )
    } finally {
      error.mockRestore()
    }
  })

  it.each([
    ['no `permissions`', {}, 'role "bad": `permissions` is not an array'],
    ['text for `inherits`', { inherits: 'role-0', permissions: [] }, 'role "bad": `inherits` is not an array'],
    [
      'a parent that is a list',
      { inherits: ['role-0', ['role-0']], permissions: [] },
      'role "bad": `inherits[1]` is not a string',
    ],
    [
      'a permission that is not an object',
      { permissions: [null] },
      'role "bad": permission at index 0 is not an object',
    ],
    [
      'a permission with no `action`',
      { permissions: [{ action: 'read', resource: 'post' }, { resource: 'post' }] },
      'role "bad": permission at index 1: `action` is not a string',
    ],
    [
      'a permission whose `resource` is a number',
      { permissions: [{ action: 'read', resource: 7 }] },
      'role "bad": permission at index 0: `resource` is not a string',
    ],
  ])('names the role for %s', async (_label, shape, expected) => {
    const error = spyError()
    const seen: Array<{ id: string; err: Error }> = []
    try {
      const bad = { id: 'bad', name: 'bad', ...shape } as unknown as AccessControl.IRole
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({ assignments: { u1: ['role-0'] }, policies: [], roles: [...rolesOf(1), bad] }),
        hooks: {
          onPolicyError: (err, id) => {
            seen.push({ id, err })
          },
        },
        mode: 'production',
      })
      expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
      // Roles are one generated policy to a hook, whichever of them is at fault.
      expect(seen[0]?.id).toBe('__rbac__')
      expect(metaOf(seen[0]?.err as IamError<'IAM_POLICY_COMPILE_FAILED'>, 'IAM_POLICY_COMPILE_FAILED').detail).toBe(
        expected,
      )
    } finally {
      error.mockRestore()
    }
  })

  it.each<[kind: string, stored: { policies?: unknown[]; roles?: unknown[] }, why: string]>([
    ['policy', { policies: malformed() }, 'Policy "bad": `rules` is missing or not an array'],
    ['policy that is `null`', { policies: [null] }, 'Policy "<unnamed>": policy at index 0 is not an object'],
    [
      'policy with text for `targets.actions`',
      { policies: [{ algorithm: 'deny-overrides', id: 'bad', name: 'bad', rules: [], targets: { actions: 'read' } }] },
      'Policy "bad": `targets.actions` is not an array',
    ],
    [
      'role',
      { roles: [...rolesOf(1), { id: 'bad', name: 'bad' }] },
      'Policy "__rbac__": role "bad": `permissions` is not an array',
    ],
    ['role that is `null`', { roles: [...rolesOf(1), null] }, 'Policy "__rbac__": role at index 1 is not an object'],
  ])('prints one line for a broken %s when no onPolicyError is set', async (_kind, stored, why) => {
    const error = spyError()
    try {
      const adapter = new IamMemoryAdapter({ assignments: { u1: ['role-0'] }, roles: rolesOf(1) })
      adapter.listPolicies = async () => (stored.policies ?? []) as AccessControl.IPolicy[]
      adapter.listRoles = async () => (stored.roles ?? rolesOf(1)) as AccessControl.IRole[]
      const engine = new IamEngine({ adapter, mode: 'production' })
      expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
      expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
      expect(error.mock.calls).toEqual([[CANNOT_USE + why]])
    } finally {
      error.mockRestore()
    }
  })

  it.each([
    [
      'an error without a code',
      () => {
        throw new Error('row is gone')
      },
      'row is gone',
    ],
    [
      'an error with another code',
      () => throwIamError('IAM_VALIDATION_FAILED', { issues: [], kind: 'role' }),
      'IAM_VALIDATION_FAILED',
    ],
  ])('prints %s itself, as no policy can be named to onPolicyError', async (_name, read, why) => {
    const error = spyError()
    const onPolicyError = vi.fn()
    try {
      const adapter = new IamMemoryAdapter({ assignments: { u1: ['role-0'] }, roles: rolesOf(1) })
      adapter.listRoles = async () => [
        {
          id: 'role-0',
          name: 'Role 0',
          get permissions() {
            return read()
          },
        },
      ]
      const engine = new IamEngine({ adapter, hooks: { onPolicyError }, mode: 'production' })
      expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
      expect(error.mock.calls).toEqual([[CANNOT_USE + why]])
      expect(onPolicyError).not.toHaveBeenCalled()
    } finally {
      error.mockRestore()
    }
  })

  it('prints again when a table that was repaired breaks again', async () => {
    const error = spyError()
    try {
      const adapter = new IamMemoryAdapter({ assignments: { u1: ['role-0'] }, policies: [], roles: rolesOf(1) })
      const engine = new IamEngine({ adapter, mode: 'production' })
      const answers: boolean[] = []
      for (const policies of [malformed(), [], malformed()]) {
        adapter.listPolicies = async () => policies
        engine.cache.invalidate()
        answers.push(await engine.can('u1', 'read', { attributes: {}, type: 'post' }))
      }
      expect(answers).toEqual([false, true, false])
      expect(error).toHaveBeenCalledTimes(2)
    } finally {
      error.mockRestore()
    }
  })

  it('prints nothing when onPolicyError hears about it', async () => {
    const error = spyError()
    try {
      await brokenEngine({ onPolicyError: () => {} }).can('u1', 'read', { attributes: {}, type: 'post' })
      expect(error).not.toHaveBeenCalled()
    } finally {
      error.mockRestore()
    }
  })

  it.each(
    (['production', 'development'] as const).flatMap((mode) => [
      { mode, row: { id: 'bad', name: 'bad' } },
      { mode, row: null },
    ]),
  )('$mode: permissions() reports it once and denies every check: a role that is $row', async ({ mode, row }) => {
    const errors: Error[] = []
    const policyErrors: Error[] = []
    const denies: unknown[] = []
    const adapter = new IamMemoryAdapter({ assignments: { u1: ['role-0'] }, roles: rolesOf(1) })
    adapter.listRoles = async () => [...rolesOf(1), row as unknown as AccessControl.IRole]
    const engine = new IamEngine({
      adapter,
      hooks: {
        onDeny: (_req, decision) => {
          denies.push(decision.failure)
        },
        onError: (err) => {
          errors.push(err)
        },
        onPolicyError: (err) => {
          policyErrors.push(err)
        },
      },
      mode,
    })
    const checks = ['post', 'page', 'file'].map((resource) => ({ action: 'read', resource }))
    expect(Object.values(await engine.permissions('u1', checks))).toEqual([false, false, false])
    expect(errors.map((err) => (err as IamError).code)).toEqual(['IAM_POLICY_COMPILE_FAILED'])
    expect(policyErrors).toEqual(errors)
    expect(denies).toEqual(['evaluation', 'evaluation', 'evaluation'])
  })

  it('does not let a throwing onPolicyError hook replace the deny', async () => {
    const error = spyError()
    try {
      const engine = brokenEngine({
        onPolicyError: () => {
          throw new Error('operator hook is buggy')
        },
      })
      expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
    } finally {
      error.mockRestore()
    }
  })
})

// `explain()` and `first-applicable` run the interpreter alone. It passes over some of the rows the table refuses, so a
// deny went missing there, or a policy meant for a few applied to everybody.
describe('a broken row is refused as well where no table is built', () => {
  const POST = { attributes: {}, type: 'post' }
  const ROLES = [
    { id: 'staff', name: 'Staff', permissions: [{ action: 'read', resource: 'post' }] },
    { id: 'banned', name: 'Banned', permissions: [] },
  ]
  const rule = (effect: string, extra: object = {}) => ({
    actions: ['read'],
    conditions: { all: [] },
    effect,
    id: `the-${effect}`,
    priority: 0,
    resources: ['post'],
    ...extra,
  })
  const policy = (rules: unknown, extra: object = {}) => [
    { algorithm: 'deny-overrides', id: 'guard', name: 'Guard', rules, ...extra },
  ]

  const ROWS: [what: string, stored: { policies?: unknown[]; roles?: unknown[] }, policyId: string, detail: string][] =
    [
      [
        'a parent that is a list, so a deny on that role is missed',
        {
          policies: policy([rule('deny')], { targets: { roles: ['banned'] } }),
          roles: [{ ...ROLES[0], inherits: [['banned']] }, ROLES[1]],
        },
        '__rbac__',
        'role "staff": `inherits[0]` is not a string',
      ],
      [
        'an action that is a list, so the deny on it is missed',
        { policies: policy([rule('allow'), rule('deny', { actions: [['read']] })]) },
        'guard',
        'rule "the-deny": `actions[0]` is not a string',
      ],
      [
        'a target that is a list, so the whole policy is passed over',
        { policies: policy([rule('deny')], { targets: { resources: [['post']] } }) },
        'guard',
        '`targets.resources[0]` is not a string',
      ],
      [
        'text for `targets`, so the policy applies to everybody',
        { policies: policy([rule('allow')], { targets: 'nobody' }), roles: [] },
        'guard',
        '`targets` is not an object',
      ],
      ['a policy without `rules`', { policies: policy(undefined) }, 'guard', '`rules` is missing or not an array'],
      ['a role that is `null`', { roles: [...ROLES, null] }, '__rbac__', 'role at index 2 is not an object'],
    ]

  function build(stored: { policies?: unknown[]; roles?: unknown[] }, policyCombine: AccessControl.PolicyCombine) {
    const told: unknown[] = []
    const errors: unknown[] = []
    const adapter = new IamMemoryAdapter({ assignments: { u1: ['staff'] }, roles: ROLES })
    adapter.listPolicies = async () => (stored.policies ?? []) as AccessControl.IPolicy[]
    adapter.listRoles = async () => (stored.roles ?? ROLES) as AccessControl.IRole[]
    const engine = new IamEngine({
      adapter,
      hooks: {
        onError: (err) => {
          errors.push((err as IamError).code)
        },
        onPolicyError: (err, id) => {
          told.push([id, metaOf(err as IamError<'IAM_POLICY_COMPILE_FAILED'>, 'IAM_POLICY_COMPILE_FAILED').detail])
        },
      },
      mode: 'development',
      policyCombine,
    })
    return { engine, errors, told }
  }

  it.each(ROWS)('first-applicable denies and names %s', async (_what, stored, policyId, detail) => {
    const { engine, errors, told } = build(stored, 'first-applicable')
    expect(await engine.can('u1', 'read', POST)).toBe(false)
    expect(errors).toEqual(['IAM_POLICY_COMPILE_FAILED'])
    expect(told).toEqual([[policyId, detail]])
    await expect(engine.preload()).rejects.toThrow('IAM_POLICY_COMPILE_FAILED')
    expect(await engine.healthCheck()).toMatchObject({ lastError: 'IAM_POLICY_COMPILE_FAILED', ok: false })
  })

  it.each(ROWS.flatMap((row) => (['and', 'first-applicable'] as const).map((combine) => [...row, combine] as const)))(
    'explain() refuses and names %s',
    async (_what, stored, policyId, detail, combine) => {
      const { engine, told } = build(stored, combine)
      await expect(engine.explain('u1', 'read', POST)).rejects.toThrow('IAM_POLICY_COMPILE_FAILED')
      expect(told).toEqual([[policyId, detail]])
    },
  )

  it('prints one line for it, however many checks there are, and answers once it is repaired', async () => {
    const error = spyError()
    try {
      const adapter = new IamMemoryAdapter({ assignments: { u1: ['staff'] }, roles: ROLES })
      const engine = new IamEngine({ adapter, mode: 'development', policyCombine: 'first-applicable' })
      adapter.listRoles = async () => [...ROLES, null as unknown as AccessControl.IRole]
      expect([await engine.can('u1', 'read', POST), await engine.can('u1', 'read', POST)]).toEqual([false, false])
      expect(error.mock.calls).toEqual([[`${CANNOT_USE}Policy "__rbac__": role at index 2 is not an object`]])
      adapter.listRoles = async () => ROLES
      engine.cache.invalidate()
      expect(await engine.can('u1', 'read', POST)).toBe(true)
    } finally {
      error.mockRestore()
    }
  })
})
