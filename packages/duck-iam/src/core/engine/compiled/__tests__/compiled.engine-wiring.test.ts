import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../../adapters/memory'
import { iamBuildPermissionKey } from '../../../../shared/keys'
import type { AccessControl } from '../../../types'
import { IamEngine } from '../../engine'

// Production (compiled table) vs development (interpreter) verdicts over the same data, per `policyCombine`.
// Each case also pins the development verdict, so two engines that deny everything cannot agree vacuously.

const roles = [{ id: 'editor', name: 'Editor', permissions: [{ action: 'update', resource: 'post' }] }]
const policies = [
  {
    id: 'ownership',
    name: 'Ownership',
    algorithm: 'deny-overrides' as const,
    rules: [
      {
        id: 'r',
        effect: 'allow' as const,
        priority: 0,
        actions: ['read'],
        resources: ['post'],
        conditions: {
          all: [{ field: 'subject.id', operator: 'eq' as const, value: '$resource.attributes.ownerId' }],
        },
      },
    ],
  },
]
const assignments = { 'user-1': ['editor'] }
const attributes = { 'user-1': {} }

describe.each(['and', 'allow-overrides'] as const)('production mode (policyCombine: %s)', (policyCombine) => {
  it('RBAC mask-covered request: production and development engines agree', async () => {
    const production = new IamEngine({
      adapter: new IamMemoryAdapter({ roles, policies, assignments, attributes }),
      defaultEffect: 'deny',
      mode: 'production',
      policyCombine,
    })
    const development = new IamEngine({
      mode: 'development',
      adapter: new IamMemoryAdapter({ roles, policies, assignments, attributes }),
      defaultEffect: 'deny',
      policyCombine,
    })
    const resource = { type: 'post', attributes: {} }
    // `editor` grants `update post` and the ownership policy has no `update` rule, so it abstains under both combines.
    expect((await development.check('user-1', 'update', resource)).allowed).toBe(true)
    expect(await production.can('user-1', 'update', resource)).toBe(
      (await development.check('user-1', 'update', resource)).allowed,
    )
  })

  it('DYNAMIC-covered request: production and development engines agree', async () => {
    const production = new IamEngine({
      adapter: new IamMemoryAdapter({ roles, policies, assignments, attributes }),
      defaultEffect: 'deny',
      mode: 'production',
      policyCombine,
    })
    const development = new IamEngine({
      mode: 'development',
      adapter: new IamMemoryAdapter({ roles, policies, assignments, attributes }),
      defaultEffect: 'deny',
      policyCombine,
    })
    const owned = { type: 'post', attributes: { ownerId: 'user-1' } }
    const notOwned = { type: 'post', attributes: { ownerId: 'someone-else' } }
    // The owned/notOwned split proves the condition ran. Allowed under 'and' too: `editor` has no `read post`,
    // so RBAC abstains and the ownership allow is the only vote.
    expect((await development.check('user-1', 'read', owned)).allowed).toBe(true)
    expect((await development.check('user-1', 'read', notOwned)).allowed).toBe(false)
    expect(await production.can('user-1', 'read', owned)).toBe(
      (await development.check('user-1', 'read', owned)).allowed,
    )
    expect(await production.can('user-1', 'read', notOwned)).toBe(
      (await development.check('user-1', 'read', notOwned)).allowed,
    )
  })

  it('permissions() batch check agrees with development for the same requests', async () => {
    const production = new IamEngine({
      adapter: new IamMemoryAdapter({ roles, policies, assignments, attributes }),
      defaultEffect: 'deny',
      mode: 'production',
      policyCombine,
    })
    const development = new IamEngine({
      mode: 'development',
      adapter: new IamMemoryAdapter({ roles, policies, assignments, attributes }),
      defaultEffect: 'deny',
      policyCombine,
    })
    const checks = [
      { action: 'update', resource: 'post' },
      { action: 'read', resource: 'post', resourceId: 'p1' },
    ] as const
    const prodMap = await production.permissions('user-1', checks)
    // Guard against a `permissions()` that denies every key passing the loop below vacuously.
    expect(prodMap[iamBuildPermissionKey('update', 'post')]).toBe(true)
    for (const c of checks) {
      const decision = await development.check('user-1', c.action, {
        type: c.resource,
        id: 'resourceId' in c ? c.resourceId : undefined,
        attributes: {},
      })
      const key = iamBuildPermissionKey(c.action, c.resource, 'resourceId' in c ? c.resourceId : undefined)
      expect(prodMap[key]).toBe(decision.allowed)
    }
  })
})

describe("production mode: 'and'-mode soundness - an irrelevant untargeted policy no longer vetoes a role grant", () => {
  it('an irrelevant second untargeted policy abstains, so the role permission still holds', async () => {
    const irrelevant = {
      id: 'irrelevant',
      name: 'Irrelevant',
      algorithm: 'deny-overrides' as const,
      rules: [
        {
          id: 'r',
          effect: 'allow' as const,
          priority: 0,
          actions: ['nothing-to-do-with-this'],
          resources: ['other'],
          conditions: { all: [] },
        },
      ],
    }
    const adapter = new IamMemoryAdapter({
      roles,
      policies: [...policies, irrelevant],
      assignments,
      attributes,
    })
    const production = new IamEngine({ adapter, defaultEffect: 'deny', mode: 'production' }) // policyCombine: 'and' default
    // `irrelevant` has no update/post rule, so it abstains instead of voting defaultEffect.
    expect(await production.can('user-1', 'update', { type: 'post', attributes: {} })).toBe(true)
  })
})

describe('production mode: mixed simple+residual RBAC on one role (regression)', () => {
  it("a scoped permission elsewhere on the same role does not veto the role's plain grant under 'and'", async () => {
    const mixedRoles = [
      {
        id: 'editor',
        name: 'Editor',
        permissions: [
          { action: 'read', resource: 'post' }, // simple
          { action: 'update', resource: 'post', scope: 'org-1' }, // rbacDynamic, unrelated cell
        ],
      },
    ]
    const adapter = new IamMemoryAdapter({
      roles: mixedRoles,
      policies: [],
      assignments: { 'user-1': ['editor'] },
      attributes: { 'user-1': {} },
    })
    const production = new IamEngine({ adapter, defaultEffect: 'deny', mode: 'production' }) // 'and' default
    const development = new IamEngine({
      mode: 'development',
      adapter: new IamMemoryAdapter({
        roles: mixedRoles,
        policies: [],
        assignments: { 'user-1': ['editor'] },
        attributes: { 'user-1': {} },
      }),
      defaultEffect: 'deny',
    })
    const resource = { type: 'post', attributes: {} }
    expect(await production.can('user-1', 'read', resource)).toBe(true)
    expect(await production.can('user-1', 'read', resource)).toBe(
      (await development.check('user-1', 'read', resource)).allowed,
    )
  })
})

describe('a subject handed straight to authorize()', () => {
  // Nothing has deduplicated or resolved these roles, unlike a subject the engine loads itself.
  const broken = { all: [{ field: 'resource.attributes.blob', operator: 'matches' as const, value: '^a+$' }] }
  const roles = [
    { id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'post' }] },
    { id: 'editor', name: 'Editor', permissions: [{ action: 'edit', conditions: broken, resource: 'post' }] },
  ]

  it.each(['development', 'production'] as const)(
    'may repeat a role or name an unknown one (mode: %s)',
    async (mode) => {
      const reported: string[] = []
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({ roles }),
        hooks: { onPolicyError: (_err, policyId) => reported.push(policyId) },
        mode,
      })
      const allowed = async (action: string, held: string[]) => {
        const answer: boolean | AccessControl.IDecision = await engine.authorize({
          action,
          resource: { attributes: { blob: 'a'.repeat(4096) }, type: 'post' },
          subject: { attributes: {}, id: 'u1', roles: held },
        })
        return typeof answer === 'boolean' ? answer : answer.allowed
      }
      expect(await allowed('read', ['ghost', 'reader', 'reader'])).toBe(true)
      expect(await allowed('read', ['ghost', 'ghost'])).toBe(false)
      // The role nothing defines is reported once, as for a subject the engine loads.
      expect(reported).toEqual(['ghost'])
      expect(await allowed('edit', ['editor', 'ghost', 'editor'])).toBe(false)
      expect(reported).toEqual(['ghost', '__rbac__'])
    },
  )

  it.each(['development', 'production'] as const)(
    'may have no scopedRoles, also when the request has a scope (mode: %s)',
    async (mode) => {
      const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles }), mode })
      const answer: boolean | AccessControl.IDecision = await engine.authorize({
        action: 'read',
        resource: { attributes: {}, type: 'post' },
        scope: 'org-1',
        subject: { attributes: {}, id: 'u1', roles: ['reader'] },
      })
      expect(typeof answer === 'boolean' ? answer : answer.allowed).toBe(true)
    },
  )
})

describe('more roles than one 32-bit word holds', () => {
  // `1 << 32` wraps to bit 0, so role-32 must get a word of its own or it borrows role-0's grants.
  const roles33 = Array.from({ length: 33 }, (_, i) => ({
    id: `role-${i}`,
    name: `Role ${i}`,
    permissions: i === 0 ? [{ action: 'delete', resource: 'secret' }] : [],
  }))
  const adapterOf33 = () =>
    new IamMemoryAdapter({
      roles: roles33,
      policies: [],
      assignments: { guest: ['role-32'], root: ['role-0'] },
      attributes: { guest: {}, root: {} },
    })

  it.each(['development', 'production'] as const)('does not alias role-32 onto role-0 (mode: %s)', async (mode) => {
    const engine = new IamEngine({ adapter: adapterOf33(), defaultEffect: 'deny', mode })
    const secret = { type: 'secret', attributes: {} }
    // role-32 has no permissions of its own, so this must deny.
    expect(await engine.can('guest', 'delete', secret)).toBe(false)
    // Not a blanket deny: role-0's real grant still works over the same config.
    expect(await engine.can('root', 'delete', secret)).toBe(true)
  })

  // Only the interpreter reads the roles as policy rules, and production never runs it.
  it('never turns the roles into policy rules in production', async () => {
    const engine = new IamEngine({ adapter: adapterOf33(), defaultEffect: 'deny', mode: 'production' })
    await engine.preload({ validator: true })
    expect(await engine.can('root', 'delete', { type: 'secret', attributes: {} })).toBe(true)
    expect(await engine.permissions('root', [{ action: 'delete', resource: 'secret' }])).toEqual({
      'delete:secret': true,
    })
    expect((await engine.healthCheck()).ok).toBe(true)
    const { mergedPolicies, rbacPolicy } = engine.stats.get()
    expect({ merged: mergedPolicies.misses, rbac: rbacPolicy.misses }).toEqual({ merged: 0, rbac: 0 })
  })
})

// A role permission that cannot be evaluated was reported under `__rbac__` alone, so with many roles nobody could tell
// which one to fix. The error now names the role whose permission it is, in both engines, and keeps its own code.
describe('a role permission that cannot be evaluated', () => {
  const THROWS = {
    all: [{ field: 'subject.attributes.level', operator: 'gt', value: 'high' }],
  } as unknown as AccessControl.IConditionGroup
  const roles: AccessControl.IRole[] = [
    { id: 'base', name: 'Base', permissions: [{ action: 'read', conditions: THROWS, resource: 'post' }] },
    { id: 'editor', inherits: ['base'], name: 'Editor', permissions: [{ action: 'edit', resource: 'post' }] },
  ]

  it.each([
    ['the table', 'and'],
    ['the interpreter', 'first-applicable'],
  ] as const)('names the role in the error %s reports', async (_, policyCombine) => {
    const reports: { code: unknown; meta: unknown; policyId: string; cause: unknown }[] = []
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ assignments: { u1: ['editor'] }, roles }),
      hooks: {
        onPolicyError: (err, policyId) =>
          reports.push({
            cause: err.cause,
            code: (err as { code?: unknown }).code,
            meta: (err as { meta?: unknown }).meta,
            policyId,
          }),
      },
      // The table cannot hold first-applicable, so development mode runs the interpreter alone.
      mode: policyCombine === 'first-applicable' ? 'development' : 'production',
      policyCombine,
    })
    const subject = { attributes: { level: 3 }, id: 'u1', roles: ['editor'] }
    const verdict = await engine.authorize({ action: 'read', resource: { attributes: {}, type: 'post' }, subject })
    // Development mode answers with the decision.
    expect(typeof verdict === 'boolean' ? verdict : verdict.allowed).toBe(false)
    // The interpreter reports the permission once for each role that holds it, here Base and Editor through Base.
    expect(reports).toHaveLength(policyCombine === 'and' ? 1 : 2)
    for (const report of reports) {
      expect(report).toMatchObject({
        code: 'IAM_CONDITION_OPERAND_TYPE',
        meta: { field: 'subject.attributes.level', permission: { action: 'read', resource: 'post' }, roleId: 'base' },
        policyId: '__rbac__',
      })
      expect(report.cause).toBeInstanceOf(Error)
    }
  })
})
