import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { illFormedComparedTextProblem, illFormedGrantProblem } from '../../../shared/well-formed'
import { IAM_MAX_TABLE_PAIRS, iamEvaluate, iamEvaluatePolicy, iamEvaluatePolicyFast } from '../..'
import { type IamError, metaOf, throwIamError } from '../../errors'
import { explainEvaluation } from '../../explain'
import { rolesToPolicy } from '../../rbac'
import type { AccessControl } from '../../types'
import { compileTable } from '../compiled/compiled.compile'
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
    // A copy kept under another key or field, or sent twice by a server, that kept the id of the row it came from.
    [
      'policy id used twice',
      {
        policies: [
          { algorithm: 'deny-overrides', id: 'twice', name: 'One', rules: [] },
          { algorithm: 'deny-overrides', id: 'twice', name: 'Two', rules: [] },
        ],
      },
      'Policy "twice": two stored policies have this id',
    ],
    [
      'role id used twice',
      { roles: [...rolesOf(1), { id: 'role-0', name: 'Copy', permissions: [{ action: 'delete', resource: 'post' }] }] },
      'Policy "__rbac__": role "role-0": two stored roles have this id',
    ],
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
      { mode, row: { id: 'role-0', inherits: 5, name: 'held', permissions: [] } },
      { mode, row: null },
    ]),
  )('$mode: permissions() reports it and denies every check: a role that is $row', async ({ mode, row }) => {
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
    // Not once for each check, but once for each load that meets the row. The person's is one when they hold the role.
    expect(policyErrors.length).toBeLessThanOrEqual(row?.id === 'role-0' ? 2 : 1)
    expect(policyErrors).toEqual(policyErrors.map(() => errors[0]))
    expect(policyErrors).not.toEqual([])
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

// `explain()` and `first-applicable` run the interpreter alone. It passed over some of the rows the table refuses, so a
// deny went missing there, or a policy meant for a few applied to everybody. On the others it threw a `TypeError` that
// named no row.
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

  /** What the engine says of a stored row holding half of a surrogate pair, which a store keeps as U+FFFD. */
  const notWellFormed = (where: string, text: string) =>
    `${where} is ${JSON.stringify(text)}, which is not well-formed text: a store keeps text as UTF-8, where half of a ` +
    'surrogate pair becomes U+FFFD, so it may not match what it names. ' +
    // The one `id` below is a role's, and deleting a role takes its grants.
    (where === '`id`'
      ? 'Save the role again under a well-formed id, grant that id to every holder of this one and point the ' +
        'policies at it, and only then delete this one, since deleting it takes its grants'
      : 'Save the row again with well-formed text')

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
        'an action that is a list, which threw a `TypeError`',
        { policies: policy([rule('allow'), rule('deny', { actions: [['read']] })]) },
        'guard',
        'rule "the-deny": `actions[0]` is not a string',
      ],
      [
        'a target that is a list, which threw a `TypeError`',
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
      [
        'a policy under the id of the one built from the roles, whose deny went behind that one',
        { policies: policy([rule('deny')], { id: '__rbac__' }) },
        '__rbac__',
        'the id "__rbac__" is kept for the policy the engine builds from the roles',
      ],
      [
        'two policies with one id, so a copy of a policy deleted by its id went on deciding',
        {
          policies: [
            ...policy([rule('allow')], { id: 'twice' }),
            ...policy([rule('allow')], { id: 'twice', name: 'Copy' }),
          ],
        },
        'twice',
        'two stored policies have this id',
      ],
      [
        'two roles with one id, so a copy under a new name stood in for the role its holders hold',
        {
          roles: [
            ROLES[0],
            { ...ROLES[0], name: 'Copy', permissions: [{ action: 'delete', resource: 'post' }] },
            ROLES[1],
          ],
        },
        '__rbac__',
        'role "staff": two stored roles have this id',
      ],
      [
        'a policy whose targets name a role in text that is not well-formed, so its deny reached none of its holders',
        { policies: policy([rule('deny')], { id: 'text', targets: { roles: ['banned\uD800'] } }) },
        'text',
        notWellFormed('`targets.roles[0]`', 'banned\uD800'),
      ],
      [
        'a role whose id is not well-formed text, which its grants are kept without',
        { roles: [...ROLES, { id: 'lone\uDBFF', name: 'Lone', permissions: [] }] },
        '__rbac__',
        `role "lone\\udbff": ${notWellFormed('`id`', 'lone\uDBFF')}`,
      ],
      [
        'a condition that compares with text that is not well-formed',
        {
          policies: policy(
            [rule('deny', { conditions: { all: [{ field: 'subject.id', operator: 'eq', value: 'u1\uDC00' }] } })],
            { id: 'text' },
          ),
        },
        'text',
        notWellFormed('`rules[0].conditions.all[0].value`', 'u1\uDC00'),
      ],
      [
        'a role that inherits a parent whose id is not well-formed text',
        { roles: [{ ...ROLES[0], inherits: ['banned\uDBFF'] }, ROLES[1]] },
        '__rbac__',
        `role "staff": ${notWellFormed('`inherits[0]`', 'banned\uDBFF')}`,
      ],
      [
        'a permission scoped to text that is not well-formed',
        {
          roles: [{ ...ROLES[0], permissions: [{ action: 'read', resource: 'post', scope: 'org\uD800' }] }, ROLES[1]],
        },
        '__rbac__',
        `role "staff": ${notWellFormed('`permissions[0].scope`', 'org\uD800')}`,
      ],
    ]

  it('loads a row with such text only in its name, description, metadata or a rule id, which no store compares', async () => {
    const cut = 'Owned by the team \uD83D'
    const { engine, told } = build(
      {
        policies: policy([rule('allow', { description: cut, id: 'r\uD800', metadata: { note: cut } })], {
          description: cut,
          name: 'Guard \uD83D',
        }),
        roles: [{ ...ROLES[0], description: cut, metadata: { 'k\uD800': cut }, name: 'Staff \uD83D' }, ROLES[1]],
      },
      'and',
    )
    expect(await engine.can('u1', 'read', POST)).toBe(true)
    expect(told).toEqual([])
  })

  function build<TMode extends AccessControl.Mode = 'development'>(
    stored: { policies?: unknown[]; roles?: unknown[] },
    policyCombine: AccessControl.PolicyCombine,
    mode: TMode = 'development' as TMode,
  ) {
    const told: unknown[] = []
    const errors: unknown[] = []
    const adapter = new IamMemoryAdapter({ assignments: { u1: ['staff'] }, roles: ROLES })
    adapter.listPolicies = async () => (stored.policies ?? []) as AccessControl.IPolicy[]
    adapter.listRoles = async () => (stored.roles ?? ROLES) as AccessControl.IRole[]
    const engine = new IamEngine<string, string, string, string, TMode>({
      adapter,
      hooks: {
        onError: (err) => {
          errors.push((err as IamError).code)
        },
        onPolicyError: (err, id) => {
          told.push([id, metaOf(err as IamError<'IAM_POLICY_COMPILE_FAILED'>, 'IAM_POLICY_COMPILE_FAILED').detail])
        },
      },
      mode,
      policyCombine,
    })
    return { adapter, engine, errors, told }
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

  // Every engine a person can build: production refuses `first-applicable`, which the table cannot represent.
  const ENGINES = [
    ['and', 'development'],
    ['first-applicable', 'development'],
    ['and', 'production'],
  ] as const

  // Its docs say it is the list the checks evaluate against. It answered from rows they refuse, such as a copy of a
  // role that kept the id and inherits another, and named roles that nobody holds.
  it.each(ROWS.flatMap((row) => ENGINES.map(([combine, mode]) => [...row, combine, mode] as const)))(
    'getEffectiveRoles() refuses and names %s',
    async (_what, stored, policyId, detail, combine, mode) => {
      const { engine, told } = build(stored, combine, mode)
      await expect(engine.getEffectiveRoles('u1')).rejects.toThrow('IAM_POLICY_COMPILE_FAILED')
      expect(told).toEqual([[policyId, detail]])
      expect(await engine.can('u1', 'read', POST)).toBe(false)
    },
  )

  it.each([
    ['a copy of the role that kept its id and inherits another', 'role "staff": two stored roles have this id'],
    ['permissions that are text', 'role "staff": `permissions` is not an array'],
  ] as const)('getEffectiveRoles() does not list the roles of %s', async (what, detail) => {
    const admin = { id: 'admin', name: 'Admin', permissions: [{ action: '*', resource: '*' }] }
    const roles = what.startsWith('a copy')
      ? [ROLES[0], admin, { ...ROLES[0], inherits: ['admin'], name: 'Copy', permissions: [] }]
      : [{ ...ROLES[0], inherits: ['admin'], permissions: 'read:post' }, admin]
    for (const [combine, mode] of ENGINES) {
      const { engine, told } = build({ roles }, combine, mode)
      await expect(engine.getEffectiveRoles('u1')).rejects.toThrow('IAM_POLICY_COMPILE_FAILED')
      expect(told).toEqual([['__rbac__', detail]])
    }
  })

  it('admin.savePolicy and admin.import refuse that id, and nothing is stored', async () => {
    const adapter = new IamMemoryAdapter({ assignments: { u1: ['staff'] }, roles: ROLES })
    const engine = new IamEngine({ adapter, mode: 'development', policyCombine: 'first-applicable' })
    const [mine] = policy([rule('deny')], { id: '__rbac__' }) as AccessControl.IPolicy[]
    const snapshot = { exportedAt: new Date(0).toISOString(), policies: [mine!], roles: [], schemaVersion: 1 as const }
    // An import names the row by its place in the snapshot.
    for (const [write, path] of [
      [() => engine.admin.savePolicy(mine!), 'id'],
      [() => engine.admin.import(snapshot), 'policies[0].id'],
    ] as const) {
      let refused: unknown
      try {
        await write()
      } catch (err) {
        refused = err
      }
      expect(metaOf(refused as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED').issues).toEqual([
        `RESERVED_ID at "${path}"`,
      ])
    }
    expect(await adapter.listPolicies()).toEqual([])
    expect(await engine.can('u1', 'read', POST)).toBe(true)
  })

  it('the evaluators that run without an engine still take the policy built from the roles', () => {
    const request = { action: 'read', resource: POST, subject: { attributes: {}, id: 'u1', roles: ['staff'] } }
    const policies = [
      rolesToPolicy(ROLES as AccessControl.IRole[]),
      ...(policy([rule('deny')]) as AccessControl.IPolicy[]),
    ]
    const subject = { originalRoles: ['staff'], scopedRolesApplied: [], subjectId: 'u1' }
    // The deny of `guard` comes first under `first-applicable`, so the roles' allow is not what decides.
    expect(iamEvaluate(policies, request, 'deny', 'first-applicable').allowed).toBe(false)
    expect(explainEvaluation(policies, request, 'deny', subject, 'first-applicable').decision.allowed).toBe(false)
    expect(iamEvaluate(policies.slice(0, 1), request, 'deny', 'first-applicable').allowed).toBe(true)
    expect(explainEvaluation(policies.slice(0, 1), request, 'deny', subject, 'first-applicable').decision.allowed).toBe(
      true,
    )
  })

  // A person's roles are read before any of this, so it is there that a role they hold turns out to be broken.
  it.each([
    ['text', 'banned'],
    ['a number', 5],
    ['an object', { 0: 'banned' }],
    ['a Set', new Set(['banned'])],
  ])('a role the person holds that inherits %s is named just the same', async (_what, inherits) => {
    const told = ['__rbac__', 'role "staff": `inherits` is not an array']
    for (const policyCombine of ['and', 'first-applicable'] as const) {
      for (const scope of [undefined, 'org-1']) {
        const { adapter, engine, ...seen } = build({ roles: [ROLES[1], { ...ROLES[0], inherits }] }, policyCombine)
        if (scope !== undefined) await adapter.assignRole('u2', 'staff', scope)
        const id = scope === undefined ? 'u1' : 'u2'
        expect(await engine.check(id, 'read', POST, undefined, scope)).toMatchObject({ failure: 'evaluation' })
        expect(seen).toEqual({ errors: ['IAM_POLICY_COMPILE_FAILED'], told: [told] })
        const explain = engine.explain(id, 'read', POST, undefined, scope)
        await expect(explain).rejects.toThrow('IAM_POLICY_COMPILE_FAILED')
        await expect(engine.getEffectiveRoles(id, scope)).rejects.toThrow('IAM_POLICY_COMPILE_FAILED')
        expect(seen.told).toEqual([told, told, told])
        // Somebody else is refused too, as every check of theirs is.
        await adapter.assignRole('u3', 'banned')
        await expect(engine.getEffectiveRoles('u3', scope)).rejects.toThrow('IAM_POLICY_COMPILE_FAILED')
        expect(await engine.can('u3', 'read', POST, undefined, scope)).toBe(false)
        expect(seen.told).toEqual([told, told, told, told, told])
      }
    }
  })

  // What the row hides is missing from the person's roles, so nobody may be remembered with those.
  it.each([
    ['text', 'banned'],
    ['a number', 5],
    ['a list that holds a number', [5]],
  ])('whoever holds a role that inherits %s is read again once it is repaired', async (_what, inherits) => {
    const rolesWith = (parents: unknown) => [{ ...ROLES[0], inherits: parents }, ROLES[1]]
    for (const policyCombine of ['and', 'first-applicable'] as const) {
      for (const scope of [undefined, 'org-1']) {
        const stored = {
          policies: policy([rule('deny')], { targets: { roles: ['banned'] } }),
          roles: rolesWith(inherits),
        }
        const { adapter, engine } = build(stored, policyCombine)
        await adapter.assignRole('u2', 'staff', scope)
        const can = () => engine.can('u2', 'read', POST, undefined, scope)
        expect(await can()).toBe(false)
        // Repaired in the database, while the engine hears about another role only.
        stored.roles = rolesWith(['banned'])
        engine.cache.invalidateRoles('another')
        expect(await can()).toBe(false)
        stored.roles = rolesWith([])
        engine.cache.invalidateRoles()
        expect(await can()).toBe(true)
      }
    }
  })

  it('getEffectiveRoles() refuses too when the broken role itself counts in another scope', async () => {
    // What "gone" inherits would count in org-1, where the person holds "staff".
    const gone = { id: 'gone', inherits: 'banned', name: 'Gone', permissions: [], scope: 'org-2' }
    const { adapter, engine } = build({ roles: [{ ...ROLES[0], inherits: ['gone'] }, ROLES[1], gone] }, 'and')
    await adapter.assignRole('u2', 'staff', 'org-1')
    await expect(engine.getEffectiveRoles('u2', 'org-1')).rejects.toThrow('IAM_POLICY_COMPILE_FAILED')
  })

  it.each(ROWS.filter(([, , policyId]) => policyId === 'guard'))(
    'the evaluators that run without an engine refuse and name %s',
    (_what, stored, policyId, detail) => {
      const policies = stored.policies as AccessControl.IPolicy[]
      const policy = policies[0] as AccessControl.IPolicy
      const request = { action: 'read', resource: POST, subject: { attributes: {}, id: 'u1', roles: [] } }
      const about = { originalRoles: [], scopedRolesApplied: [], subjectId: 'u1' }
      for (const evaluate of [
        () => iamEvaluate(policies, request),
        () => iamEvaluatePolicy(policy, request),
        () => iamEvaluatePolicyFast(policy, request),
        () => explainEvaluation(policies, request, 'deny', about),
      ]) {
        let meta: unknown
        try {
          evaluate()
        } catch (err) {
          meta = metaOf(err as IamError<'IAM_POLICY_COMPILE_FAILED'>, 'IAM_POLICY_COMPILE_FAILED')
        }
        expect(meta).toEqual({ detail, policyId })
      }
    },
  )

  it.each([
    ['a row that is `null`', [...ROLES, null], 'role at index 2 is not an object'],
    ['a role the person holds', [{ ...ROLES[0], inherits: 'banned' }], 'role "staff": `inherits` is not an array'],
  ])('prints one line for %s, whatever is asked, and answers once it is repaired', async (_what, rows, problem) => {
    const error = spyError()
    try {
      const adapter = new IamMemoryAdapter({ assignments: { u1: ['staff'] }, roles: ROLES })
      const engine = new IamEngine({ adapter, mode: 'development', policyCombine: 'first-applicable' })
      adapter.listRoles = async () => rows as AccessControl.IRole[]
      expect([await engine.can('u1', 'read', POST), await engine.can('u1', 'read', POST)]).toEqual([false, false])
      await expect(engine.explain('u1', 'read', POST)).rejects.toThrow('IAM_POLICY_COMPILE_FAILED')
      expect(error.mock.calls).toEqual([[`${CANNOT_USE}Policy "__rbac__": ${problem}`]])
      adapter.listRoles = async () => ROLES
      engine.cache.invalidate()
      expect(await engine.can('u1', 'read', POST)).toBe(true)
    } finally {
      error.mockRestore()
    }
  })
})

// SECURITY: the table holds a cell for each pair of an action and a resource that a role or a policy names, about 21
// bytes each, in every process that checks. A 130 KB policy that named 5,000 of each asked each one for half a gigabyte.
describe('a table too large to build', () => {
  const POST_CHECK = { attributes: {}, type: 'post' }

  /** `n` actions on `post`, and `read` on `m` resources: `n + 1` actions by `m + 1` resources. */
  const wide = (n: number, m: number, from = 0): AccessControl.IRole[] => [
    {
      id: 'actions',
      name: 'actions',
      permissions: Array.from({ length: n }, (_, i) => ({ action: `a${i}`, resource: 'post' })),
    },
    {
      id: 'resources',
      name: 'resources',
      permissions: Array.from({ length: m }, (_, i) => ({ action: 'read', resource: `r${from + i}` })),
    },
  ]

  const engineOver = (roles: AccessControl.IRole[], onError?: (err: Error) => void) => {
    const adapter = new IamMemoryAdapter({ assignments: { u1: ['actions'] }, roles })
    return { adapter, engine: new IamEngine({ adapter, hooks: { onError }, mode: 'production' }) }
  }

  const policyOn = (id: string, resources: string[]): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id,
    name: id,
    rules: [{ actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'r1', priority: 0, resources }],
  })

  const issuesOf = async (write: Promise<unknown>): Promise<readonly string[]> => {
    try {
      await write
    } catch (err) {
      return metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED').issues
    }
    return []
  }

  it('builds one of exactly the limit', async () => {
    expect(IAM_MAX_TABLE_PAIRS).toBe(1_000_000)
    const { engine } = engineOver(wide(999, 999))
    expect(await engine.can('u1', 'a0', POST_CHECK)).toBe(true)
  })

  it('denies every check one pair past it, and names the counts once', async () => {
    const error = spyError()
    const seen: Error[] = []
    try {
      const { engine } = engineOver(wide(1000, 999), (err) => seen.push(err))
      expect([await engine.can('u1', 'a0', POST_CHECK), await engine.can('u1', 'a1', POST_CHECK)]).toEqual([
        false,
        false,
      ])
      expect(error).toHaveBeenCalledTimes(1)
      expect(String(error.mock.calls[0]?.[0])).toContain(CANNOT_USE)
      expect(metaOf(seen[0] as IamError<'IAM_TABLE_TOO_LARGE'>, 'IAM_TABLE_TOO_LARGE')).toEqual({
        actions: 1001,
        indexed: 0,
        limit: 1_000_000,
        resources: 1000,
      })
    } finally {
      error.mockRestore()
    }
  })

  // SECURITY: `explain()` and `first-applicable` build no table. The interpreter read the rows with no limit of its own,
  // so it answered where every check was denied: `explain()` said allowed, and `first-applicable` allowed.
  describe('where no table is built', () => {
    const devEngineOver = (
      roles: AccessControl.IRole[],
      policyCombine: AccessControl.PolicyCombine,
      onError?: (err: Error) => void,
    ) =>
      new IamEngine({
        adapter: new IamMemoryAdapter({ assignments: { u1: ['actions'] }, roles }),
        hooks: { onError },
        mode: 'development',
        policyCombine,
      })

    it.each(['and', 'first-applicable'] as const)(
      'explain() throws one pair past it and answers at it (policyCombine: %s)',
      async (policyCombine) => {
        const error = spyError()
        try {
          const over = devEngineOver(wide(1000, 999), policyCombine)
          await expect(over.explain('u1', 'a0', POST_CHECK)).rejects.toThrow('IAM_TABLE_TOO_LARGE')
          await expect(over.explain('u1', 'a0', POST_CHECK)).rejects.toThrow('IAM_TABLE_TOO_LARGE')
          expect(error).toHaveBeenCalledTimes(1)
          expect(String(error.mock.calls[0]?.[0])).toContain(CANNOT_USE)
        } finally {
          error.mockRestore()
        }
        const at = devEngineOver(wide(999, 999), policyCombine)
        expect((await at.explain('u1', 'a0', POST_CHECK)).decision.allowed).toBe(true)
      },
    )

    it('first-applicable denies every check one pair past it, as do preload() and healthCheck()', async () => {
      const error = spyError()
      const seen: Error[] = []
      try {
        const engine = devEngineOver(wide(1000, 999), 'first-applicable', (err) => seen.push(err))
        expect([await engine.can('u1', 'a0', POST_CHECK), await engine.can('u1', 'a1', POST_CHECK)]).toEqual([
          false,
          false,
        ])
        expect(metaOf(seen[0] as IamError<'IAM_TABLE_TOO_LARGE'>, 'IAM_TABLE_TOO_LARGE')).toEqual({
          actions: 1001,
          indexed: 0,
          limit: 1_000_000,
          resources: 1000,
        })
        expect(await engine.permissions('u1', [{ action: 'a0', resource: 'post' }])).toEqual({ 'a0:post': false })
        await expect(engine.preload()).rejects.toThrow('IAM_TABLE_TOO_LARGE')
        expect(await engine.healthCheck()).toMatchObject({ lastError: 'IAM_TABLE_TOO_LARGE', ok: false })
        expect(error).toHaveBeenCalledTimes(1)
      } finally {
        error.mockRestore()
      }
      expect(await devEngineOver(wide(999, 999), 'first-applicable').can('u1', 'a0', POST_CHECK)).toBe(true)
    })
  })

  it('counts the names of a rule too, and refuses before it fills a cell', () => {
    const names = (prefix: string, n: number) => Array.from({ length: n }, (_, i) => `${prefix}${i}`)
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'p',
      name: 'p',
      rules: [
        {
          actions: names('a', 2000),
          conditions: { all: [] },
          effect: 'allow',
          id: 'r1',
          priority: 0,
          resources: names('r', 2000),
        },
      ],
    }
    const start = performance.now()
    expect(() => compileTable([], [policy], 'and')).toThrow('IAM_TABLE_TOO_LARGE')
    // Filling the 4,000,000 cells of the rule took longer than refusing them.
    expect(performance.now() - start).toBeLessThan(200)
  })

  /**
   * A policy the table leaves out because a rule of it holds a wildcard, with `rules` more rules of 10 actions on 100
   * resources. The index files 2 entries for the wildcard rule, and 1,011 for each other: the rule, 10 actions and
   * 1,000 pairs.
   */
  const indexedOnly = (id: string, rules: number): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id,
    name: id,
    rules: [
      { actions: ['*'], conditions: { all: [] }, effect: 'deny', id: 'w', priority: 0, resources: ['nothing'] },
      ...Array.from({ length: rules }, (_, i) => ({
        actions: Array.from({ length: 10 }, (_, k) => `${id}-a${i}-${k}`),
        conditions: { all: [] },
        effect: 'allow' as const,
        id: `r${i}`,
        priority: 0,
        resources: Array.from({ length: 100 }, (_, k) => `r${k}`),
      })),
    ],
  })

  // SECURITY: such a policy goes around the table, and its index takes up to 12 times a cell's room for each entry. One
  // policy within every limit of `validatePolicy` indexed a million pairs, 93 MB, and each further one as much again.
  it('counts each entry that the index of a policy with a wildcard files as twelve cells', () => {
    expect(() => compileTable([], [indexedOnly('p', 82)], 'and')).not.toThrow()
    let thrown: unknown
    try {
      compileTable([], [indexedOnly('p', 83)], 'and')
    } catch (err) {
      thrown = err
    }
    expect(metaOf(thrown as IamError<'IAM_TABLE_TOO_LARGE'>, 'IAM_TABLE_TOO_LARGE')).toEqual({
      actions: 0,
      indexed: 83_915,
      limit: 1_000_000,
      resources: 0,
    })
  })

  it('counts a wildcard in targets alone, and the actions and the rules of the index as well as its pairs', () => {
    const rules = (n: number): AccessControl.IPolicy => ({
      algorithm: 'deny-overrides',
      id: 'targets',
      name: 'targets',
      rules: Array.from({ length: n }, (_, i) => ({
        actions: Array.from({ length: 1000 }, (_, k) => `a${i}-${k}`),
        conditions: { all: [] },
        effect: 'allow' as const,
        id: `r${i}`,
        priority: 0,
        resources: ['post'],
      })),
      targets: { actions: ['*'] },
    })
    // 2,001 entries a rule: the rule, 1,000 actions and 1,000 pairs.
    expect(() => compileTable([], [rules(41)], 'and')).not.toThrow()
    expect(() => compileTable([], [rules(42)], 'and')).toThrow('IAM_TABLE_TOO_LARGE')
  })

  it('admin.savePolicy refuses a policy with a wildcard whose index would pass it', async () => {
    const { adapter, engine } = engineOver(wide(1, 1))
    await engine.admin.savePolicy(indexedOnly('first', 60))
    expect(await issuesOf(engine.admin.savePolicy(indexedOnly('second', 25)))).toEqual([
      'LIMIT_EXCEEDED: The table would hold 2 actions x 2 resources = 4 pairs, and the index of the policies with a wildcard 85939 entries, which count 12 pairs each: 1031272 in all; the limit is 1000000',
    ])
    expect(await adapter.getPolicy('second')).toBeNull()
    expect(await engine.can('u1', 'a0', POST_CHECK)).toBe(true)
  })

  it('leaves out the names only a wildcard reads, which take no cell', () => {
    const names = (prefix: string, n: number) => Array.from({ length: n }, (_, i) => `${prefix}${i}`)
    const role: AccessControl.IRole = {
      id: 'wild',
      name: 'wild',
      permissions: names('r', 2000).map((resource) => ({ action: '*', resource })),
    }
    // One wildcard makes the whole policy one the interpreter reads, so none of its names takes a cell.
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'p',
      name: 'p',
      rules: [
        {
          actions: ['*', ...names('a', 2000)],
          conditions: { all: [] },
          effect: 'allow',
          id: 'r1',
          priority: 0,
          resources: names('r', 2000),
        },
      ],
    }
    expect(() => compileTable([role], [policy], 'and')).not.toThrow()
  })

  it('admin.savePolicy refuses the policy that would pass it, and nothing changes', async () => {
    const { adapter, engine } = engineOver(wide(999, 998))
    await engine.admin.savePolicy(policyOn('fits', ['r-new']))
    expect(await issuesOf(engine.admin.savePolicy(policyOn('over', ['r-other'])))).toEqual([
      'LIMIT_EXCEEDED: The table would hold 1000 actions x 1001 resources = 1001000 pairs; the limit is 1000000',
    ])
    expect(await adapter.getPolicy('over')).toBeNull()
    expect(await engine.can('u1', 'a0', POST_CHECK)).toBe(true)
  })

  it('admin.saveRole refuses the role that would pass it, and counts the row it replaces only once', async () => {
    const { adapter, engine } = engineOver(wide(999, 999))
    // The same number of resources, other ones: the old row's go with it.
    await engine.admin.saveRole(wide(999, 999, 5000)[1] as AccessControl.IRole)
    const grown = wide(1000, 999)[0] as AccessControl.IRole
    expect(await issuesOf(engine.admin.saveRole(grown))).toEqual([
      'LIMIT_EXCEEDED: The table would hold 1001 actions x 1000 resources = 1001000 pairs; the limit is 1000000',
    ])
    expect((await adapter.getRole('actions'))?.permissions).toHaveLength(999)
    expect(await engine.can('u1', 'a0', POST_CHECK)).toBe(true)
  })

  it('admin.import counts the rows it keeps: in merge mode the stored ones too, in replace mode its own', async () => {
    const { adapter, engine } = engineOver(wide(999, 999))
    const snapshot = {
      exportedAt: new Date(0).toISOString(),
      policies: [],
      roles: wide(999, 999, 5000).slice(1),
      schemaVersion: 1 as const,
    }
    const extra = { id: 'extra', name: 'extra', permissions: [{ action: 'read', resource: 'r-extra' }] }
    expect(await issuesOf(engine.admin.import({ ...snapshot, roles: [...snapshot.roles, extra] }))).toEqual([
      'LIMIT_EXCEEDED: The table would hold 1000 actions x 1001 resources = 1001000 pairs; the limit is 1000000',
    ])
    expect(await adapter.getRole('extra')).toBeNull()
    await engine.admin.import({ ...snapshot, roles: [...wide(999, 998, 5000), extra] }, { mode: 'replace' })
    expect(await engine.can('u1', 'a0', POST_CHECK)).toBe(true)
  })
})

// SECURITY: the engine refuses to load more policies than `maxPolicies` or roles than `maxRoles`, and every check is then
// denied, the admin's own with them. The write that would get there is refused instead, as one past the table's size.
describe('a store with more rows than the engine loads', () => {
  const POST_CHECK = { attributes: {}, type: 'post' }
  const reader: AccessControl.IRole = {
    id: 'reader',
    name: 'reader',
    permissions: [{ action: 'read', resource: 'post' }],
  }
  const policy = (id: string): AccessControl.IPolicy => ({ algorithm: 'deny-overrides', id, name: id, rules: [] })
  const role = (id: string): AccessControl.IRole => ({ id, name: id, permissions: [] })

  const capped = () => {
    const stored = new IamMemoryAdapter({ assignments: { u1: ['reader'] }, policies: [policy('p1')], roles: [reader] })
    // `withClient` hands out the same rows, as a transaction over them would.
    const adapter = Object.assign(stored, { withClient: () => stored })
    const engine = new IamEngine({ adapter, maxPolicies: 2, maxRoles: 2, mode: 'development' })
    return { adapter, engine }
  }

  const issuesOf = async (write: Promise<unknown>): Promise<readonly string[]> => {
    try {
      await write
    } catch (err) {
      return metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED').issues
    }
    return []
  }

  it('admin.savePolicy refuses the policy past maxPolicies, and saves over a stored one', async () => {
    const { adapter, engine } = capped()
    await engine.admin.savePolicy(policy('p2'))
    expect(await issuesOf(engine.admin.savePolicy(policy('p3')))).toEqual([
      'LIMIT_EXCEEDED: The store would hold 3 policies; maxPolicies is 2',
    ])
    expect(await adapter.getPolicy('p3')).toBeNull()
    await engine.admin.savePolicy({ ...policy('p2'), name: 'renamed' })
    expect(await engine.can('u1', 'read', POST_CHECK)).toBe(true)
  })

  it('admin.saveRole refuses the role past maxRoles', async () => {
    const { adapter, engine } = capped()
    await engine.admin.saveRole(role('second'))
    expect(await issuesOf(engine.admin.saveRole(role('third')))).toEqual([
      'LIMIT_EXCEEDED: The store would hold 3 roles; maxRoles is 2',
    ])
    expect(await adapter.getRole('third')).toBeNull()
    expect(await engine.can('u1', 'read', POST_CHECK)).toBe(true)
  })

  it('admin.import counts the rows it keeps', async () => {
    const { adapter, engine } = capped()
    const snapshot = {
      exportedAt: new Date(0).toISOString(),
      policies: [policy('p2'), policy('p3')],
      roles: [],
      schemaVersion: 1 as const,
    }
    expect(await issuesOf(engine.admin.import(snapshot))).toEqual([
      'LIMIT_EXCEEDED: The store would hold 3 policies; maxPolicies is 2',
    ])
    expect(await adapter.getPolicy('p2')).toBeNull()
    await engine.admin.import({ ...snapshot, roles: [reader] }, { mode: 'replace' })
    expect(await engine.can('u1', 'read', POST_CHECK)).toBe(true)
  })

  it('the admin of a transaction view counts against the same caps', async () => {
    const { adapter, engine } = capped()
    await engine.admin.savePolicy(policy('p2'))
    const bound = engine.withTransaction('tx')
    expect(await issuesOf(bound.admin.savePolicy(policy('p3')))).toEqual([
      'LIMIT_EXCEEDED: The store would hold 3 policies; maxPolicies is 2',
    ])
  })
})

// SECURITY: a store deletes a role with its grants. Told to save a ban role under a well-formed id and delete the old
// one, or to revoke a grant by its exact text, an admin who did it in that order lifted the ban for good, and nothing
// recorded who held it. The fix a message gives must keep the ban on at each step.
describe('the fix a message gives for text that is not well-formed keeps a ban on', () => {
  it('a role whose id is not well-formed is granted under the new id before it is deleted', () => {
    const problem = illFormedComparedTextProblem('role', { id: 'banned\uDBFF', name: 'Banned', permissions: [] })
    expect(problem).toContain(
      'Save the role again under a well-formed id, grant that id to every holder of this one and point the policies at ' +
        'it, and only then delete this one, since deleting it takes its grants',
    )
    const steps = ['Save the role again', 'grant that id', 'point the policies', 'only then delete']
    const at = steps.map((step) => problem?.indexOf(step) ?? -1)
    expect(at.every((place) => place >= 0)).toBe(true)
    expect([...at].sort((a, b) => a - b)).toEqual(at)
  })

  it('a grant of text that is not well-formed is granted again before it is revoked', () => {
    const problem = illFormedGrantProblem(['banned\uDBFF'], [])
    expect(problem).toMatch(
      /Grant it again with well-formed text first, under a role saved with a well-formed id if the role id is what is wrong, then revoke this one by its exact text$/,
    )
    expect(problem).not.toMatch(/\. Revoke it by its exact text$/)
    expect(illFormedGrantProblem([], [{ role: 'banned', scope: 'org\uD800' }])).toMatch(/then revoke this one/)
  })

  it('CONTROL: a policy, which holds no grants, is saved again and the old one deleted', () => {
    const problem = illFormedComparedTextProblem('policy', { id: 'guard\uD800', name: 'Guard', rules: [] })
    expect(problem).toMatch(/Save the row again under a well-formed id, and delete this one$/)
    expect(
      illFormedComparedTextProblem('role', { id: 'staff', inherits: ['b\uD800'], name: 'S', permissions: [] }),
    ).toMatch(/Save the row again with well-formed text$/)
  })
})
