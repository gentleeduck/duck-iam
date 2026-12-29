import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl, IamRequest } from '../../types'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

// Regression coverage for cross-scope role inheritance (see `resolveSubject` in engine.loaders.ts).

type Action = 'read' | 'manageRoles'
type ResourceType = 'post' | 'users'
type RoleId = 'marketplace-guest' | 'marketplace-owner' | 'company-superadmin' | 'unscoped-reader' | 'company-lead'
type Scope = 'company' | 'marketplace' | 'unrelated'

const marketplaceGuestRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'marketplace-guest',
  name: 'Marketplace Guest',
  scope: 'marketplace',
  permissions: [{ action: 'read', resource: 'post' }],
}

const marketplaceOwnerRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'marketplace-owner',
  name: 'Marketplace Owner',
  scope: 'marketplace',
  permissions: [{ action: 'manageRoles', resource: 'users' }],
}

// Inherits marketplace-owner on purpose; declares no permissions of its own.
const companySuperadminRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'company-superadmin',
  name: 'Company Superadmin',
  scope: 'company',
  inherits: ['marketplace-owner'],
  permissions: [],
}

// Declares no scope of its own - an inherited copy must fall back to the assignment row's scope.
const unscopedReaderRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'unscoped-reader',
  name: 'Unscoped Reader',
  permissions: [{ action: 'read', resource: 'post' }],
}

const companyLeadRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'company-lead',
  name: 'Company Lead',
  scope: 'company',
  inherits: ['unscoped-reader'],
  permissions: [],
}

function createEngine() {
  const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
    roles: [marketplaceGuestRole, marketplaceOwnerRole, companySuperadminRole, unscopedReaderRole, companyLeadRole],
  })
  return { adapter, engine: new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 }) }
}

describe('Engine.can() - cross-scope role inheritance', () => {
  it('sees inherited authority at the inherited-into scope, even when a literal low-privilege role is also assigned there', async () => {
    const { adapter, engine } = createEngine()

    await adapter.assignRole('user-1', 'company-superadmin', 'company')
    await adapter.assignRole('user-1', 'marketplace-guest', 'marketplace')

    expect(await engine.can('user-1', 'manageRoles', { type: 'users', attributes: {} }, undefined, 'marketplace')).toBe(
      true,
    )
    expect(await engine.can('user-1', 'read', { type: 'post', attributes: {} }, undefined, 'marketplace')).toBe(true)
  })

  it('sees inherited authority at the inherited-into scope purely from inheritance, with no literal assignment at that scope at all', async () => {
    const { adapter, engine } = createEngine()

    await adapter.assignRole('user-2', 'company-superadmin', 'company')

    expect(await engine.can('user-2', 'manageRoles', { type: 'users', attributes: {} }, undefined, 'marketplace')).toBe(
      true,
    )
  })

  it('does not leak the inherited authority into a scope unrelated to either role', async () => {
    const { adapter, engine } = createEngine()

    await adapter.assignRole('user-4', 'company-superadmin', 'company')

    expect(await engine.can('user-4', 'manageRoles', { type: 'users', attributes: {} }, undefined, 'unrelated')).toBe(
      false,
    )
  })

  it("does not drift a direct assignment into the role's own default scope when it was explicitly assigned elsewhere", async () => {
    const { adapter, engine } = createEngine()

    // Assigned at 'company' though it declares 'marketplace'; retagging would grant at a scope never recorded.
    await adapter.assignRole('user-5', 'marketplace-guest', 'company')

    expect(await engine.can('user-5', 'read', { type: 'post', attributes: {} }, undefined, 'marketplace')).toBe(false)
    expect(await engine.can('user-5', 'read', { type: 'post', attributes: {} }, undefined, 'company')).toBe(false)
  })

  it("tags an inherited role that declares no scope with the assignment row's scope", async () => {
    const { adapter, engine } = createEngine()

    await adapter.assignRole('user-6', 'company-lead', 'company')

    // unscoped-reader declares no scope, so its inherited copy must carry the row's scope or the filter drops it.
    expect(await engine.getEffectiveRoles('user-6', 'company')).toEqual(['company-lead', 'unscoped-reader'])
    expect(await engine.getEffectiveRoles('user-6', 'unrelated')).toEqual([])
    expect(await engine.can('user-6', 'read', { type: 'post', attributes: {} }, undefined, 'company')).toBe(true)
    expect(await engine.can('user-6', 'read', { type: 'post', attributes: {} }, undefined, 'unrelated')).toBe(false)
  })

  // `'*'` grants in every scope, as no scope does. Read as a scope of its own, no request would ever match it.
  it.each(['*', undefined, null])("tags an inherited role scoped %s with the assignment row's scope", async (scope) => {
    const base = { id: 'base', name: 'Base', permissions: [], scope } as AccessControl.IRole
    const adapter = new IamMemoryAdapter({
      policies: [
        {
          algorithm: 'deny-overrides',
          id: 'no-base',
          name: 'No base',
          rules: [
            { actions: ['read'], conditions: { all: [] }, effect: 'deny', id: 'd', priority: 1, resources: ['post'] },
          ],
          targets: { roles: ['base'] },
        },
      ],
      roles: [
        base,
        { id: 'editor', inherits: ['base'], name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] },
      ],
    })
    await adapter.assignRole('user-7', 'editor', 'org-1')
    const engine = new IamEngine({ adapter })

    expect(await engine.getEffectiveRoles('user-7', 'org-1')).toEqual(['editor', 'base'])
    expect(await engine.getEffectiveRoles('user-7', 'org-2')).toEqual([])
    expect(await engine.getEffectiveRoles('user-7', '*')).toEqual([])
    // The deny targets a role held only through `inherits`.
    expect(await engine.can('user-7', 'read', { type: 'post', attributes: {} }, undefined, 'org-1')).toBe(false)
  })

  it('does not regress a same-scope check with no cross-scope inheritance involved', async () => {
    const { adapter, engine } = createEngine()

    await adapter.assignRole('user-3', 'marketplace-guest', 'marketplace')

    expect(await engine.can('user-3', 'read', { type: 'post', attributes: {} }, undefined, 'marketplace')).toBe(true)
    expect(await engine.can('user-3', 'manageRoles', { type: 'users', attributes: {} }, undefined, 'marketplace')).toBe(
      false,
    )
  })
})

// SECURITY: a policy's `targets.roles` and a condition on `subject.roles` read the role ids the subject holds. `can()`
// closes those over `inherits` when it loads the subject. `authorize()` takes a subject the caller built, so it closes
// that one the same way, or a deny that targets an inherited role would be skipped.
describe('Engine.authorize() - roles held through inherits', () => {
  const post = { attributes: {}, id: 'p1', type: 'post' }
  const anything = (id: string, effect: AccessControl.Effect, actions: string[]): AccessControl.IRule => ({
    actions,
    conditions: { all: [] },
    effect,
    id,
    priority: 0,
    resources: ['*'],
  })
  const suspendViewers: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'suspend-viewers',
    name: 'Suspend viewers',
    rules: [anything('d', 'deny', ['*'])],
    targets: { roles: ['viewer'] },
  }
  const viewersPublish: AccessControl.IPolicy = {
    algorithm: 'allow-overrides',
    id: 'viewers-publish',
    name: 'Viewers publish',
    rules: [anything('a', 'allow', ['publish'])],
    targets: { roles: ['viewer'] },
  }
  const viewersExport: AccessControl.IPolicy = {
    algorithm: 'allow-overrides',
    id: 'viewers-export',
    name: 'Viewers export',
    rules: [
      {
        ...anything('e', 'allow', ['export']),
        conditions: { all: [{ field: 'subject.roles', operator: 'contains', value: 'viewer' }] },
      },
    ],
  }
  const roles: AccessControl.IRole[] = [
    { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
    {
      id: 'editor',
      inherits: ['viewer'],
      name: 'Editor',
      permissions: [{ action: 'delete', resource: 'post' }],
    },
  ]
  const engineWith = (policies: AccessControl.IPolicy[], mode: AccessControl.Mode) =>
    new IamEngine<string, string, string, string, AccessControl.Mode>({
      adapter: new IamMemoryAdapter({ assignments: { alice: ['editor'] }, policies, roles }),
      mode,
    })
  const verdictOf = (answer: boolean | AccessControl.IDecision) =>
    typeof answer === 'boolean' ? answer : answer.allowed
  const editor = { attributes: {}, id: 'alice', roles: ['editor'] }
  const projected = { attributes: {}, id: 'alice', roles: [], scopedRoles: [{ role: 'editor', scope: 'org-1' }] }

  it.each(['production', 'development'] as const)(
    'a deny that targets a role the subject inherits applies, as in can() (%s)',
    async (mode) => {
      const engine = engineWith([suspendViewers], mode)
      expect(await engine.can('alice', 'delete', post)).toBe(false)
      expect(verdictOf(await engine.authorize({ action: 'delete', resource: post, subject: editor }))).toBe(false)
      const atOrg = { action: 'delete', resource: post, scope: 'org-1', subject: projected }
      expect(verdictOf(await engine.authorize(atOrg))).toBe(false)
    },
  )

  it.each(['production', 'development'] as const)(
    'a subject or a scoped role made of a class is closed as well (%s)',
    async (mode) => {
      class Session {
        readonly attributes = {}
        readonly id = 'alice'
        get roles(): string[] {
          return ['editor']
        }
      }
      class Grant {
        get role(): string {
          return 'editor'
        }
        get scope(): string {
          return 'org-1'
        }
      }
      const engine = engineWith([suspendViewers], mode)
      expect(verdictOf(await engine.authorize({ action: 'delete', resource: post, subject: new Session() }))).toBe(
        false,
      )
      const granted = { ...projected, scopedRoles: [new Grant()] }
      const atOrg = { action: 'delete', resource: post, scope: 'org-1', subject: granted }
      expect(verdictOf(await engine.authorize(atOrg))).toBe(false)
      // Control: the role itself grants the delete.
      const open = engineWith([], mode)
      expect(verdictOf(await open.authorize({ action: 'delete', resource: post, subject: new Session() }))).toBe(true)
      expect(verdictOf(await open.authorize(atOrg))).toBe(true)
    },
  )

  it.each(['production', 'development'] as const)(
    'an allow that targets a role the subject inherits applies too, as in can() (%s)',
    async (mode) => {
      const engine = engineWith([viewersPublish], mode)
      expect(await engine.can('alice', 'publish', post)).toBe(true)
      expect(verdictOf(await engine.authorize({ action: 'publish', resource: post, subject: editor }))).toBe(true)
    },
  )

  it.each(['production', 'development'] as const)(
    'a condition on subject.roles sees a role the subject inherits, as in can() (%s)',
    async (mode) => {
      const engine = engineWith([viewersExport], mode)
      expect(await engine.can('alice', 'export', post)).toBe(true)
      expect(verdictOf(await engine.authorize({ action: 'export', resource: post, subject: editor }))).toBe(true)
    },
  )

  it('an inherited role that declares a scope of its own is held there only, as in can()', async () => {
    const scopedRoles: AccessControl.IRole[] = [
      { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }], scope: 'org-2' },
      { id: 'editor', inherits: ['viewer'], name: 'Editor', permissions: [{ action: 'delete', resource: 'post' }] },
    ]
    const adapter = new IamMemoryAdapter({ policies: [suspendViewers], roles: scopedRoles })
    await adapter.assignRole('alice', 'editor', 'org-1')
    await adapter.assignRole('alice', 'editor', 'org-2')
    const engine = new IamEngine({ adapter })
    for (const scope of ['org-1', 'org-2']) {
      const subject = {
        attributes: {},
        id: 'alice',
        roles: [],
        scopedRoles: [
          { role: 'editor', scope: 'org-1' },
          { role: 'editor', scope: 'org-2' },
        ],
      }
      const authorized = await engine.authorize({ action: 'delete', resource: post, scope, subject })
      expect(authorized).toBe(await engine.can('alice', 'delete', post, undefined, scope))
    }
    expect(await engine.can('alice', 'delete', post, undefined, 'org-1')).toBe(true)
    expect(await engine.can('alice', 'delete', post, undefined, 'org-2')).toBe(false)
  })

  it('a subject whose roles inherit nothing is evaluated as it was given', async () => {
    const seen: unknown[] = []
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ roles }),
      hooks: {
        beforeEvaluate: (req) => {
          seen.push(req.subject)
          return req
        },
      },
    })
    const viewer = { attributes: {}, id: 'bob', roles: ['viewer', 'ghost'] }
    expect(await engine.authorize({ action: 'read', resource: post, subject: viewer })).toBe(true)
    // A copy, as the caller may hand this subject to the next check, with the grants held at the scope: none here.
    expect(seen).toEqual([{ ...viewer, grants: [] }])
    expect(seen[0]).not.toBe(viewer)
  })

  it('beforeEvaluate sees the roles closed, the ones given first and in their places, as in can()', async () => {
    const seen: unknown[] = []
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ assignments: { alice: ['editor'] }, roles }),
      hooks: {
        beforeEvaluate: (req) => {
          seen.push(req.subject.roles)
          return req
        },
      },
    })
    const given = ['ghost', 'editor']
    await engine.authorize({ action: 'read', resource: post, subject: { ...editor, roles: given } })
    await engine.can('alice', 'read', post)
    expect(seen).toEqual([
      ['ghost', 'editor', 'viewer'],
      ['editor', 'viewer'],
    ])
    expect(given).toEqual(['ghost', 'editor'])
  })

  it('beforeEvaluate sees the scoped roles closed, each inherited one at its scope, after the ones given', async () => {
    const seen: unknown[] = []
    const ladder: AccessControl.IRole[] = [
      { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
      { id: 'auditor', name: 'Auditor', permissions: [{ action: 'export', resource: 'post' }], scope: 'org-9' },
      { id: 'editor', inherits: ['viewer'], name: 'Editor', permissions: [{ action: 'delete', resource: 'post' }] },
      { id: 'lead', inherits: ['editor', 'auditor'], name: 'Lead', permissions: [] },
    ]
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ roles: ladder }),
      hooks: {
        beforeEvaluate: (req) => {
          seen.push(req.subject.scopedRoles)
          return req
        },
      },
    })
    const given = [
      { role: 'lead', scope: 'org-1' },
      { role: 'viewer', scope: 'org-2' },
      { attributes: { seat: 'a' }, role: 'editor', scope: 'org-3' },
    ]
    const subject = { attributes: {}, id: 'alice', roles: [], scopedRoles: given }
    expect(await engine.authorize({ action: 'read', resource: post, scope: 'org-1', subject })).toBe(true)
    expect(seen).toEqual([
      [
        ...given,
        { role: 'editor', scope: 'org-1' },
        { role: 'viewer', scope: 'org-1' },
        { role: 'auditor', scope: 'org-9' },
        { attributes: { seat: 'a' }, role: 'viewer', scope: 'org-3' },
      ],
    ])
    expect((seen[0] as unknown[])[0]).not.toBe(given[0])
    expect(given).toHaveLength(3)
  })

  // The hook runs before the request is refused, so it may repair it.
  it.each(['production', 'development'] as const)(
    'roles that beforeEvaluate repairs are closed as well (%s)',
    async (mode) => {
      const seen: unknown[] = []
      const repairing = (policies: AccessControl.IPolicy[]) =>
        new IamEngine<string, string, string, string, AccessControl.Mode>({
          adapter: new IamMemoryAdapter({ policies, roles }),
          hooks: {
            beforeEvaluate: (req) => {
              seen.push(req.subject.roles)
              const text: unknown = req.subject.roles
              return { ...req, subject: { ...req.subject, roles: String(text).split(',') } }
            },
          },
          mode,
        })
      const request = {
        action: 'delete',
        resource: post,
        subject: { ...editor, roles: 'editor' as unknown as string[] },
      }
      expect(verdictOf(await repairing([]).authorize(request))).toBe(true)
      expect(verdictOf(await repairing([suspendViewers]).authorize(request))).toBe(false)
      expect(seen).toEqual(['editor', 'editor'])
    },
  )

  it.each(['production', 'development'] as const)(
    'a subject holding a role more than 32 levels below another is denied, as in can() (%s)',
    async (mode) => {
      const chain: AccessControl.IRole[] = Array.from({ length: 34 }, (_, i) => ({
        id: `r${i}`,
        inherits: i === 33 ? [] : [`r${i + 1}`],
        name: `R${i}`,
        permissions: [{ action: 'read', resource: 'post' }],
      }))
      const seen: string[] = []
      const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({
        adapter: new IamMemoryAdapter({ roles: chain }),
        hooks: { onError: (err) => void seen.push((err as { code?: string }).code ?? err.message) },
        mode,
      })
      const subject = { attributes: {}, id: 'carol', roles: ['r0'] }
      expect(verdictOf(await engine.authorize({ action: 'read', resource: post, subject }))).toBe(false)
      expect(seen).toEqual(['IAM_INHERITANCE_TOO_DEEP'])
    },
  )

  // The depth limit counts the shortest way to a role from any role held, so a role far below one is near another.
  it('a role far below one role held is in reach when another role held is near it, as in can()', async () => {
    const chain: AccessControl.IRole[] = Array.from({ length: 41 }, (_, i) => ({
      id: `r${i}`,
      inherits: i === 40 ? [] : [`r${i + 1}`],
      name: `R${i}`,
      permissions: [{ action: 'read', resource: 'post' }],
    }))
    const seen: string[] = []
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ assignments: { carol: ['r0', 'r20'] }, roles: chain }),
      hooks: { onError: (err) => void seen.push((err as { code?: string }).code ?? err.message) },
    })
    expect(await engine.can('carol', 'read', post)).toBe(true)
    const both = { attributes: {}, id: 'carol', roles: ['r0', 'r20'] }
    expect(await engine.authorize({ action: 'read', resource: post, subject: both })).toBe(true)
    expect(seen).toEqual([])
    // Control: from `r0` alone, `r33` is 33 levels up.
    const one = { attributes: {}, id: 'carol', roles: ['r0'] }
    expect(await engine.authorize({ action: 'read', resource: post, subject: one })).toBe(false)
    expect(seen).toEqual(['IAM_INHERITANCE_TOO_DEEP'])
  })

  it('roles held together get each role they inherit once, after them, as can() holds them', async () => {
    const catalog: AccessControl.IRole[] = [
      ...roles,
      { id: 'auditor', inherits: ['viewer', 'reader'], name: 'Auditor', permissions: [] },
      { id: 'reader', name: 'Reader', permissions: [] },
    ]
    const seen: unknown[] = []
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ assignments: { alice: ['editor', 'auditor'] }, roles: catalog }),
      hooks: {
        beforeEvaluate: (req) => {
          seen.push(req.subject.roles)
          return req
        },
      },
    })
    const subject = { attributes: {}, id: 'alice', roles: ['editor', 'auditor'] }
    await engine.authorize({ action: 'read', resource: post, subject })
    await engine.authorize({ action: 'read', resource: post, subject })
    expect(seen).toEqual([
      ['editor', 'auditor', 'viewer', 'reader'],
      ['editor', 'auditor', 'viewer', 'reader'],
    ])
    expect([...(await engine.getEffectiveRoles('alice'))].sort()).toEqual(['auditor', 'editor', 'reader', 'viewer'])
    expect(subject.roles).toEqual(['editor', 'auditor'])
  })

  // 6.0.0 read the role list once for an uncached authorize(), to build the table. Closing the subject read it once
  // more, before the table read it again, so a check at `cacheTTL: 0` cost half as much again. With beforeEvaluate
  // wired it still reads the rows again after the hook, as 6.0.0 read them there; see the cases below.
  it.each([
    ['production', 'and'],
    ['development', 'and'],
    ['development', 'first-applicable'],
  ] as const)(
    'an uncached authorize() reads the role list once and closes the subject over it (%s, %s)',
    async (mode, policyCombine) => {
      const adapter = new IamMemoryAdapter({ assignments: { alice: ['editor'] }, policies: [suspendViewers], roles })
      await adapter.assignRole('alice', 'editor', 'org-1')
      const listRoles = vi.spyOn(adapter, 'listRoles')
      const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({
        adapter,
        cacheTTL: 0,
        mode,
        policyCombine,
      })
      for (const [request, scope] of [
        [{ action: 'delete', resource: post, subject: editor }, undefined],
        [{ action: 'delete', resource: post, scope: 'org-1', subject: projected }, 'org-1'],
      ] as const) {
        listRoles.mockClear()
        const authorized = verdictOf(await engine.authorize(request))
        expect(listRoles, JSON.stringify(request.subject)).toHaveBeenCalledTimes(1)
        // The inherited role is held as can() holds it: a deny on `viewer` applies where the table has it decide.
        expect(authorized).toBe(await engine.can('alice', 'delete', post, undefined, scope))
        if (policyCombine === 'and') expect(authorized).toBe(false)
      }
    },
  )

  // SECURITY: the rows read before beforeEvaluate are evaluated only while nothing invalidated them, as 6.0.0 read
  // them after the hook. At `cacheTTL: 0` they have lapsed by then anyway; with a longer one only the drop tells.
  it.each([
    ['production', 'and'],
    ['development', 'and'],
    ['development', 'first-applicable'],
  ] as const)(
    'a revoke published while beforeEvaluate runs applies to that check (%s, %s)',
    async (mode, policyCombine) => {
      const editorRole = roles[1] as AccessControl.IRole
      for (const cacheTTL of [0, 60]) {
        const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({
          adapter: new IamMemoryAdapter({ roles }),
          cacheTTL,
          hooks: {
            // Through the admin, which drops the table, as an invalidation from another engine does.
            beforeEvaluate: async (req) => {
              await engine.admin.saveRole({ ...editorRole, permissions: [] })
              return req
            },
          },
          mode,
          policyCombine,
        })
        // The first check, so nothing is cached and the rows are read before the hook.
        expect(
          verdictOf(await engine.authorize({ action: 'delete', resource: post, subject: editor })),
          `${cacheTTL}`,
        ).toBe(false)
      }
    },
  )

  // SECURITY: with no hook, the rows read to close the subject are the ones the check evaluates, while nothing dropped
  // the table since. Little runs in between, and nothing of the caller's, as the request is copied at the call: here
  // the store publishes a revoke once it has answered the read.
  it.each([
    ['production', 'and'],
    ['development', 'and'],
    ['development', 'first-applicable'],
  ] as const)(
    'a revoke published between the read and the evaluation applies to the check (%s, %s)',
    async (mode, policyCombine) => {
      const editorRole = roles[1] as AccessControl.IRole
      const adapter = new IamMemoryAdapter({ roles })
      const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({
        adapter,
        cacheTTL: 0,
        mode,
        policyCombine,
      })
      const stored = adapter.listRoles.bind(adapter)
      let published = false
      vi.spyOn(adapter, 'listRoles').mockImplementation(async (options) => {
        const rows = await stored(options)
        if (!published) {
          published = true
          // The memory adapter writes before it awaits anything.
          void adapter.saveRole({ ...editorRole, permissions: [] })
          engine.cache.invalidateRoles()
        }
        return rows
      })
      const answer = await engine.authorize({ action: 'delete', resource: post, subject: editor })
      expect(published).toBe(true)
      expect(verdictOf(answer)).toBe(false)
    },
  )

  // SECURITY: a hook can take any time, and 6.0.0 read the rows after it. So the rows read before it to close the
  // subject are evaluated only while they are still cached: a write that lands while the hook runs applies, published
  // or not.
  it.each([
    ['production', 'and'],
    ['development', 'and'],
    ['development', 'first-applicable'],
  ] as const)(
    'with beforeEvaluate wired, an uncached authorize() reads the rows again after it, and sees a write made while it ran (%s, %s)',
    async (mode, policyCombine) => {
      const editorRole = roles[1] as AccessControl.IRole
      const suspendEditors = { ...suspendViewers, id: 'suspend-editors', targets: { roles: ['editor'] } }
      // Each write, and whether the check must then deny under this combine.
      const changes: [string, (adapter: IamMemoryAdapter, unreadable: () => void) => unknown, boolean][] = [
        ['a role loses its permission', (adapter) => adapter.saveRole({ ...editorRole, permissions: [] }), true],
        ['a deny policy is added', (adapter) => adapter.savePolicy(suspendEditors), policyCombine === 'and'],
        // The memory adapter refuses such a row, and a store of another kind may hold one.
        ['a role row that cannot be read', (_adapter, unreadable) => unreadable(), true],
      ]
      for (const [name, change, denies] of changes) {
        const adapter = new IamMemoryAdapter({ roles })
        const stored = adapter.listRoles.bind(adapter)
        let broken = false
        const listRoles = vi
          .spyOn(adapter, 'listRoles')
          .mockImplementation(async (options) =>
            broken
              ? [roles[0] as AccessControl.IRole, { ...editorRole, inherits: 'viewer' as never }]
              : stored(options),
          )
        let write: (() => unknown) | undefined
        const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({
          adapter,
          cacheTTL: 0,
          hooks: {
            beforeEvaluate: async (req) => {
              await write?.()
              return req
            },
          },
          mode,
          policyCombine,
        })
        const request = { action: 'delete', resource: post, subject: editor }
        expect(verdictOf(await engine.authorize(request)), name).toBe(true)
        // Straight to the store, as another process writes when no invalidator is attached: nothing is dropped.
        write = () =>
          change(adapter, () => {
            broken = true
          })
        listRoles.mockClear()
        const during = verdictOf(await engine.authorize(request))
        const reads = listRoles.mock.calls.length
        write = undefined
        // As the next check, which reads the rows only after the write.
        expect(during, name).toBe(verdictOf(await engine.authorize(request)))
        if (denies) expect(during, name).toBe(false)
        // Once before the hook, to close the subject, and once after it.
        expect(reads, name).toBe(2)
      }
    },
  )

  it.each([
    ['production', 'and'],
    ['development', 'and'],
    ['development', 'first-applicable'],
  ] as const)(
    'rows read before beforeEvaluate that lapse while it runs are read again after it (%s, %s)',
    async (mode, policyCombine) => {
      vi.useFakeTimers()
      try {
        const editorRole = roles[1] as AccessControl.IRole
        const adapter = new IamMemoryAdapter({ roles })
        const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))
        const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({
          adapter,
          // 40 ms, and the hook takes 80.
          cacheTTL: 0.04,
          hooks: {
            beforeEvaluate: async (req) => {
              await sleep(10)
              // Straight to the store, with no invalidation, so only the lapse makes the check read it again.
              await adapter.saveRole({ ...editorRole, permissions: [] })
              await sleep(70)
              return req
            },
          },
          mode,
          policyCombine,
        })
        const pending = engine.authorize({ action: 'delete', resource: post, subject: editor })
        await vi.advanceTimersByTimeAsync(80)
        expect(verdictOf(await pending)).toBe(false)
      } finally {
        vi.useRealTimers()
      }
    },
  )

  // `authorize()` keeps what each role inherits for the role list it read; a list read after a write is another one.
  it('a role written through the admin is closed as written by the next authorize()', async () => {
    const editorRole = roles[1] as AccessControl.IRole
    const guest: AccessControl.IRole = { id: 'guest', name: 'Guest', permissions: [] }
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ policies: [suspendViewers], roles: [...roles, guest] }),
    })
    const request = { action: 'delete', resource: post, subject: editor }
    expect(await engine.authorize(request)).toBe(false)
    await engine.admin.saveRole({ ...editorRole, inherits: ['guest'] })
    expect(await engine.authorize(request)).toBe(true)
    // SECURITY: the other way round, a deny on a role it now inherits applies at once.
    await engine.admin.saveRole({ ...editorRole, inherits: ['viewer'] })
    expect(await engine.authorize(request)).toBe(false)
  })

  // `can()` has always held such a role there (see "Scope and inheritance" in the scoped roles guide). Up to 6.0.0
  // `authorize()` did not, so this is what an app that projects memberships into `scopedRoles` gets on upgrade.
  it.each(['flat', 'hierarchical'] as const)(
    'an inherited role that declares a scope of its own is held at that scope, also where no grant given is (%s)',
    async (scopeMode) => {
      const catalog: AccessControl.IRole[] = [
        {
          id: 'org2-admin',
          name: 'Org 2 admin',
          permissions: [{ action: 'delete', resource: 'post' }],
          scope: 'org-2',
        },
        { id: 'editor', inherits: ['org2-admin'], name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] },
      ]
      const org2AdminsExport: AccessControl.IPolicy = {
        algorithm: 'allow-overrides',
        id: 'org2-admins-export',
        name: 'Org 2 admins export',
        rules: [anything('x', 'allow', ['export'])],
        targets: { roles: ['org2-admin'] },
      }
      const adapter = new IamMemoryAdapter({ policies: [org2AdminsExport], roles: catalog })
      await adapter.assignRole('alice', 'editor', 'org-1')
      const engine = new IamEngine({ adapter, scopeMode })
      // The one grant given is at org-1.
      const subject = { attributes: {}, id: 'alice', roles: [], scopedRoles: [{ role: 'editor', scope: 'org-1' }] }
      for (const action of ['read', 'delete', 'export']) {
        for (const scope of ['org-1', 'org-2']) {
          const authorized = await engine.authorize({ action, resource: post, scope, subject })
          expect(authorized, `${action} at ${scope}`).toBe(await engine.can('alice', action, post, undefined, scope))
        }
      }
      // Both what the inherited role grants and an allow that targets it answer at org-2.
      expect(await engine.authorize({ action: 'delete', resource: post, scope: 'org-2', subject })).toBe(true)
      expect(await engine.authorize({ action: 'export', resource: post, scope: 'org-2', subject })).toBe(true)
      expect(await engine.authorize({ action: 'read', resource: post, scope: 'org-2', subject })).toBe(false)
    },
  )

  // `override` reads only the most specific level that holds a grant, and an inherited role is held at the scope it
  // declares. There it displaces the role that confers it, but a deny that targets that role still counts there, as one
  // aimed at a role between a grant and a role that declares a scope does. An allow that needs a role to be absent
  // grants there, as the level `override` drops takes the role with it. See "Override shadowing" in the scoped roles
  // guide.
  it.each(['production', 'development'] as const)(
    'under override, a role inherited at a narrower scope displaces the one assigned there, as in can() (%s)',
    async (mode) => {
      const catalog: AccessControl.IRole[] = [
        { id: 'admin', inherits: ['team-writer'], name: 'Admin', permissions: [{ action: 'read', resource: 'post' }] },
        {
          id: 'team-writer',
          name: 'Team writer',
          permissions: [{ action: 'delete', resource: 'post' }],
          scope: 'org-1.team-a',
        },
      ]
      const noAdminDelete: AccessControl.IPolicy = {
        algorithm: 'deny-overrides',
        id: 'no-admin-delete',
        name: 'Admins never delete',
        rules: [anything('d', 'deny', ['delete'])],
        targets: { roles: ['admin'] },
      }
      const verdicts = async (scopeCombine: 'union' | 'override') => {
        const adapter = new IamMemoryAdapter({ policies: [noAdminDelete], roles: catalog })
        await adapter.assignRole('alice', 'admin', 'org-1')
        const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({
          adapter,
          mode,
          scopeCombine,
          scopeMode: 'hierarchical',
        })
        const subject = { attributes: {}, id: 'alice', roles: [], scopedRoles: [{ role: 'admin', scope: 'org-1' }] }
        const seen: Record<string, boolean> = {}
        for (const scope of ['org-1', 'org-1.team-a']) {
          seen[`can@${scope}`] = await engine.can('alice', 'delete', post, undefined, scope)
          const authorized = await engine.authorize({ action: 'delete', resource: post, scope, subject })
          seen[`authorize@${scope}`] = verdictOf(authorized)
        }
        return seen
      }
      expect(await verdicts('union')).toEqual({
        'authorize@org-1': false,
        'authorize@org-1.team-a': false,
        'can@org-1': false,
        'can@org-1.team-a': false,
      })
      // At org-1.team-a the subject holds `team-writer` alone, and the deny on `admin`, which grants it, counts there.
      expect(await verdicts('override')).toEqual({
        'authorize@org-1': false,
        'authorize@org-1.team-a': false,
        'can@org-1': false,
        'can@org-1.team-a': false,
      })

      // Members read, unless they are suspended. `suspended` is held at org-a and `member` at org-a.team-1.
      const absent = async (scopeCombine: 'union' | 'override', conditions: AccessControl.IConditionGroup) => {
        const membersRead: AccessControl.IPolicy = {
          algorithm: 'deny-overrides',
          id: 'members-read',
          name: 'Members read unless suspended',
          rules: [{ actions: ['read'], conditions, effect: 'allow', id: 'r', priority: 1, resources: ['post'] }],
        }
        const adapter = new IamMemoryAdapter({
          policies: [membersRead],
          roles: [
            { id: 'member', name: 'Member', permissions: [] },
            { id: 'suspended', name: 'Suspended', permissions: [] },
          ],
        })
        await adapter.assignRole('bob', 'suspended', 'org-a')
        await adapter.assignRole('bob', 'member', 'org-a.team-1')
        const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({
          adapter,
          mode,
          scopeCombine,
          scopeMode: 'hierarchical',
        })
        const scopedRoles = [
          { role: 'suspended', scope: 'org-a' },
          { role: 'member', scope: 'org-a.team-1' },
        ]
        const subject = { attributes: {}, id: 'bob', roles: [], scopedRoles }
        const scope = 'org-a.team-1'
        return {
          authorize: verdictOf(await engine.authorize({ action: 'read', resource: post, scope, subject })),
          can: await engine.can('bob', 'read', post, undefined, scope),
        }
      }
      const member = { field: 'subject.roles', operator: 'contains', value: 'member' } as const
      const notSuspended = { field: 'subject.roles', operator: 'not_contains', value: 'suspended' } as const
      const suspended = { field: 'subject.roles', operator: 'contains', value: 'suspended' } as const
      for (const conditions of [{ all: [member, notSuspended] }, { all: [member, { none: [suspended] }] }]) {
        expect(await absent('union', conditions)).toEqual({ authorize: false, can: false })
        // At org-a.team-1 the subject holds `member` alone, so the allow finds no `suspended` to refuse.
        expect(await absent('override', conditions)).toEqual({ authorize: true, can: true })
      }
    },
  )
})

// SECURITY: a role held through `inherits` is held at its own declared scope, else at the grant's. Its permissions also
// reach the scope of every role above it, through that role's rules, and there a deny on it missed: every path agreed
// on the allow. Each shape below grants the permission at that scope, and the deny must hold there too.
// `top` inherits `mid`, which inherits `dir`, and only `dir` declares a scope. `peer` inherits `dir` too, and nobody holds
// it. A grant of `top` holds `dir` at org-a, where `top` and `mid` are not held.
const BETWEEN: AccessControl.IRole[] = [
  { id: 'dir', name: 'Dir', permissions: [{ action: 'read', resource: 'user' }], scope: 'org-a' },
  { id: 'mid', inherits: ['dir'], name: 'Mid', permissions: [{ action: 'read', resource: 'doc' }] },
  { id: 'top', inherits: ['mid'], name: 'Top', permissions: [{ action: 'update', resource: 'doc' }] },
  { id: 'peer', inherits: ['dir'], name: 'Peer', permissions: [] },
]
type BetweenConfig = { scopeMode?: 'flat' | 'hierarchical'; scopeCombine?: 'union' | 'override' }
const BETWEEN_CONFIGS: readonly [name: string, config: BetweenConfig][] = [
  ['flat', {}],
  ['union', { scopeCombine: 'union', scopeMode: 'hierarchical' }],
  ['override', { scopeCombine: 'override', scopeMode: 'hierarchical' }],
]
const HIERARCHICAL_CONFIGS = BETWEEN_CONFIGS.slice(1)
// A deny aimed at a role between the assigned role and a role that declares its own scope counts at that scope, and so
// does one aimed at the assigned role. A grant from another tenant, and in hierarchical mode one below the scope, at it
// and at a scope beside the grant's.
const BETWEEN_SHAPES = (['mid', 'top'] as const).flatMap((denied) => [
  ...BETWEEN_CONFIGS.map(([name, config]) => ({
    checks: [['read', 'user', 'org-a']] as [string, string, string][],
    config,
    denied,
    grant: ['top', 'org-b'] as [string, string],
    name: `a deny on ${denied}, between the grant and a role that declares a scope, from another tenant, ${name}`,
    roles: BETWEEN,
  })),
  ...HIERARCHICAL_CONFIGS.map(([name, config]) => ({
    checks: [
      ['read', 'user', 'org-a'],
      ['read', 'user', 'org-a.team-2'],
    ] as [string, string, string][],
    config,
    denied,
    grant: ['top', 'org-a.team-1'] as [string, string],
    name: `a deny on ${denied}, between the grant and a role that declares a scope above it, ${name}`,
    roles: BETWEEN,
  })),
])

describe('a deny on an inherited role holds wherever its permissions reach', () => {
  // `contractor` and `vendor-ops` inherit each other, and only `vendor-ops` declares a scope.
  const CONTRACTOR: AccessControl.IRole[] = [
    {
      id: 'contractor',
      inherits: ['vendor-ops'],
      name: 'Contractor',
      permissions: [{ action: 'delete', resource: 'doc' }],
    },
    {
      id: 'vendor-ops',
      inherits: ['contractor'],
      name: 'Vendor ops',
      permissions: [{ action: 'read', resource: 'doc' }],
      scope: 'org-b',
    },
  ]
  type Grant = [role: string, scope: string]
  interface IShape {
    readonly name: string
    readonly roles: AccessControl.IRole[]
    readonly denied: string
    readonly grant: Grant
    readonly checks: readonly [action: string, resource: string, scope: string][]
    readonly config?: { scopeMode?: 'flat' | 'hierarchical'; scopeCombine?: 'union' | 'override' }
  }
  const SHAPES: IShape[] = [
    {
      // A middle role declares a scope, and the role below it declares none.
      checks: [['read', 'invoice', 'org-2']],
      denied: 'billing',
      grant: ['member', 'org-1'],
      name: 'a middle role that declares a scope',
      roles: [
        { id: 'billing', name: 'Billing', permissions: [{ action: 'read', resource: 'invoice' }] },
        { id: 'org2-lead', inherits: ['billing'], name: 'Org2 lead', permissions: [], scope: 'org-2' },
        { id: 'member', inherits: ['org2-lead'], name: 'Member', permissions: [] },
      ],
    },
    {
      // The role below declares a scope, and one of its permissions is global on purpose.
      checks: [['read', 'guide', 'org-2']],
      denied: 'org1-reviewer',
      grant: ['editor', 'org-2'],
      name: "a permission scoped '*'",
      roles: [
        {
          id: 'org1-reviewer',
          name: 'Org1 reviewer',
          permissions: [
            { action: 'approve', resource: 'post' },
            { action: 'read', resource: 'guide', scope: '*' },
          ],
          scope: 'org-1',
        },
        {
          id: 'editor',
          inherits: ['org1-reviewer'],
          name: 'Editor',
          permissions: [{ action: 'update', resource: 'post' }],
        },
      ],
    },
    {
      checks: [['read', 'ticket', 'org-acme']],
      denied: 'tier2',
      grant: ['csm', 'org-acme'],
      name: 'a permission granted at a scope of its own',
      roles: [
        {
          id: 'tier2',
          name: 'Tier 2',
          permissions: [
            { action: 'update', resource: 'ticket' },
            { action: 'read', resource: 'ticket', scope: 'org-acme' },
          ],
          scope: 'support',
        },
        { id: 'csm', inherits: ['tier2'], name: 'CSM', permissions: [{ action: 'read', resource: 'account' }] },
      ],
    },
    ...(['union', 'override'] as const).map(
      (scopeCombine): IShape => ({
        checks: [['read', 'ticket', 'org-acme.eu']],
        config: { scopeCombine, scopeMode: 'hierarchical' },
        denied: 'tier2',
        grant: ['csm', 'org-acme'],
        name: `a permission granted below the grant's scope, hierarchical, ${scopeCombine}`,
        roles: [
          {
            id: 'tier2',
            name: 'Tier 2',
            permissions: [{ action: 'read', resource: 'ticket', scope: 'org-acme.eu' }],
            scope: 'support',
          },
          { id: 'csm', inherits: ['tier2'], name: 'CSM', permissions: [{ action: 'read', resource: 'account' }] },
        ],
      }),
    ),
    {
      // The middle role passes on a permission of the role below it, which reaches the grant's scope through the role
      // above. So a deny on the middle role holds there too, as `rolesToPolicy` gives each role every permission below.
      checks: [['read', 'invoice', 'org-1']],
      denied: 'org2-lead',
      grant: ['member', 'org-1'],
      name: 'a middle role that declares a scope, at the scope of the grant',
      roles: [
        { id: 'billing', name: 'Billing', permissions: [{ action: 'read', resource: 'invoice' }] },
        { id: 'org2-lead', inherits: ['billing'], name: 'Org2 lead', permissions: [], scope: 'org-2' },
        { id: 'member', inherits: ['org2-lead'], name: 'Member', permissions: [] },
      ],
    },
    ...(['union', 'override'] as const).map(
      (scopeCombine): IShape => ({
        // The role below declares a scope above the grant's. Under override the roles held at the grant's scope take
        // the ones held above it from every request below, so it must be held at the grant's scope as well.
        checks: [['read', 'ticket', 'org.eu.x']],
        config: { scopeCombine, scopeMode: 'hierarchical' },
        denied: 'auditor',
        grant: ['lead', 'org.eu'],
        name: `a role that declares a scope above the grant's, hierarchical, ${scopeCombine}`,
        roles: [
          {
            id: 'auditor',
            name: 'Auditor',
            permissions: [{ action: 'read', resource: 'ticket', scope: 'org.eu.x' }],
            scope: 'org',
          },
          { id: 'lead', inherits: ['auditor'], name: 'Lead', permissions: [] },
        ],
      }),
    ),
    {
      // A cycle: `lead`, held at org-b, passes on the assigned role's own permission through `middle`, so a deny on
      // `middle` holds at org-b, where the assigned role is not held and its own rules do not grant.
      checks: [['read', 'doc', 'org-b']],
      denied: 'middle',
      grant: ['owner', 'org-a'],
      name: 'a three-role cycle',
      roles: [
        { id: 'owner', inherits: ['lead'], name: 'Owner', permissions: [{ action: 'read', resource: 'doc' }] },
        { id: 'lead', inherits: ['middle'], name: 'Lead', permissions: [], scope: 'org-b' },
        { id: 'middle', inherits: ['owner'], name: 'Middle', permissions: [], scope: 'org-c' },
      ],
    },
    ...(
      [
        [undefined, 'org-a'],
        [{ scopeMode: 'hierarchical', scopeCombine: 'union' }, 'org-a'],
        [{ scopeMode: 'hierarchical', scopeCombine: 'override' }, 'org-a'],
        [{ scopeMode: 'hierarchical', scopeCombine: 'union' }, 'org-a.team'],
        [{ scopeMode: 'hierarchical', scopeCombine: 'override' }, 'org-a.team'],
      ] as const
    ).map(
      ([config, at]): IShape => ({
        // A two-role cycle: `vendor-ops` passes the assigned role's own permission back to it, so a deny on it holds
        // where the assigned role is held.
        checks: [['delete', 'doc', at]],
        config,
        denied: 'vendor-ops',
        grant: ['contractor', 'org-a'],
        name: `a two-role cycle, at ${at}, ${config?.scopeMode ?? 'flat'} ${config?.scopeCombine ?? ''}`,
        roles: CONTRACTOR,
      }),
    ),
    {
      // The same cycle the other way: the assigned role's own permission comes back to it at org-b, through
      // `vendor-ops`, so a deny on the assigned role holds there too.
      checks: [['delete', 'doc', 'org-b']],
      denied: 'contractor',
      grant: ['contractor', 'org-a'],
      name: 'a two-role cycle, a deny on the assigned role where its permission comes back',
      roles: CONTRACTOR,
    },
    ...(['checker', 'clerk'] as const).map(
      (denied): IShape => ({
        // A three-role cycle through a role with no grants of its own.
        checks: [['approve', 'expense', 'org-a']],
        denied,
        grant: ['manager', 'org-a'],
        name: `a three-role cycle, a freeze on ${denied}`,
        roles: [
          {
            id: 'manager',
            inherits: ['checker'],
            name: 'Manager',
            permissions: [{ action: 'approve', resource: 'expense' }],
          },
          { id: 'checker', inherits: ['clerk'], name: 'Checker', permissions: [], scope: 'org-b' },
          { id: 'clerk', inherits: ['manager'], name: 'Clerk', permissions: [], scope: 'org-c' },
        ],
      }),
    ),
    ...BETWEEN_SHAPES,
    {
      // The diamond scoped.mdx shows: an unscoped inner role reached through an org-a parent and an org-b parent.
      checks: [
        ['read', 'post', 'org-a'],
        ['read', 'post', 'org-b'],
        ['read', 'post', 'org-x'],
      ],
      denied: 'inner',
      grant: ['top', 'org-x'],
      name: 'a diamond',
      roles: [
        { id: 'inner', name: 'Inner', permissions: [{ action: 'read', resource: 'post' }] },
        { id: 'a-admin', inherits: ['inner'], name: 'A admin', permissions: [], scope: 'org-a' },
        { id: 'b-admin', inherits: ['inner'], name: 'B admin', permissions: [], scope: 'org-b' },
        { id: 'top', inherits: ['a-admin', 'b-admin'], name: 'Top', permissions: [] },
      ],
    },
  ]
  const deny = (role: string): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id: `suspend-${role}`,
    name: `Suspend ${role}`,
    rules: [{ actions: ['*'], conditions: { all: [] }, effect: 'deny', id: 'd', priority: 0, resources: ['*'] }],
    targets: { roles: [role] },
  })

  /** What every path answers for each check, `[path, check, answer]`. */
  async function answers(shape: IShape, policies: AccessControl.IPolicy[]): Promise<[string, string, boolean][]> {
    const [role, scope] = shape.grant
    const adapter = new IamMemoryAdapter({ policies, roles: shape.roles })
    await adapter.assignRole('alice', role, scope)
    const prod = new IamEngine({ adapter, ...shape.config })
    const dev = new IamEngine({ adapter, mode: 'development', ...shape.config })
    const uncached = new IamEngine({ adapter, cacheTTL: 0, ...shape.config })
    const firstApplicable = new IamEngine({
      adapter,
      mode: 'development',
      policyCombine: 'first-applicable',
      ...shape.config,
    })
    const hooked = new IamEngine({ adapter, hooks: { beforeEvaluate: (req) => req }, ...shape.config })
    const subject = { attributes: {}, id: 'alice', roles: [], scopedRoles: [{ role, scope }] }
    const out: [string, string, boolean][] = []
    for (const [action, type, at] of shape.checks) {
      const resource = { attributes: {}, id: 'x1', type }
      const check = `${action} ${type} at ${at}`
      const permissions = await prod.permissions('alice', [{ action, resource: type, resourceId: 'x1', scope: at }])
      out.push(
        ['can', check, await prod.can('alice', action, resource, undefined, at)],
        ['can, cacheTTL 0', check, await uncached.can('alice', action, resource, undefined, at)],
        [
          'check, first-applicable',
          check,
          (await firstApplicable.check('alice', action, resource, undefined, at)).allowed,
        ],
        ['can, beforeEvaluate', check, await hooked.can('alice', action, resource, undefined, at)],
        ['authorize, beforeEvaluate', check, await hooked.authorize({ action, resource, scope: at, subject })],
        ['check', check, (await dev.check('alice', action, resource, undefined, at)).allowed],
        ['permissions', check, Object.values(permissions)[0] === true],
        ['explain', check, (await dev.explain('alice', action, resource, undefined, at)).decision.allowed],
        ['authorize', check, await prod.authorize({ action, resource, scope: at, subject })],
        ['authorize, development', check, (await dev.authorize({ action, resource, scope: at, subject })).allowed],
      )
    }
    return out
  }

  it.each(SHAPES.map((shape) => [shape.name, shape] as const))('%s', async (_name, shape) => {
    const denied = await answers(shape, [deny(shape.denied)])
    expect(denied.filter(([, , allowed]) => allowed)).toEqual([])
    // Control: without the deny each check is allowed, so the answers above come from the deny.
    const allowed = await answers(shape, [])
    expect(allowed.filter(([, , yes]) => !yes)).toEqual([])
  })

  // The roles between count at the declared scope for a deny alone. Neither their own permissions nor a policy aimed at
  // them grant there.
  it.each(BETWEEN_CONFIGS)(
    'the roles between grant nothing at the scope a role below declares, %s',
    async (_n, config) => {
      const exportFor = (role: string): AccessControl.IPolicy => ({
        algorithm: 'allow-overrides',
        id: `export-${role}`,
        name: `Export for ${role}`,
        rules: [
          {
            actions: ['export'],
            conditions: { all: [] },
            effect: 'allow',
            id: 'a',
            priority: 0,
            resources: ['report'],
          },
        ],
        targets: { roles: [role] },
      })
      const viaCondition: AccessControl.IPolicy = {
        algorithm: 'allow-overrides',
        id: 'export-when-mid',
        name: 'Export when mid',
        rules: [
          {
            actions: ['export'],
            conditions: { all: [{ field: 'subject.roles', operator: 'contains', value: 'mid' }] },
            effect: 'allow',
            id: 'a',
            priority: 0,
            resources: ['invoice'],
          },
        ],
      }
      const shape: IShape = {
        checks: [
          ['read', 'doc', 'org-a'],
          ['update', 'doc', 'org-a'],
          ['export', 'report', 'org-a'],
          ['export', 'invoice', 'org-a'],
        ],
        config,
        denied: 'mid',
        grant: ['top', 'org-b'],
        name: 'grants',
        roles: BETWEEN,
      }
      const policies = [exportFor('mid'), exportFor('top'), viaCondition]
      expect((await answers(shape, policies)).filter(([, , allowed]) => allowed)).toEqual([])
      // Control: each is granted at the grant's scope.
      const atGrant = await answers({ ...shape, checks: shape.checks.map(([a, r]) => [a, r, 'org-b']) }, policies)
      expect(atGrant.filter(([, , allowed]) => !allowed)).toEqual([])
    },
  )

  it.each(BETWEEN_CONFIGS)('a deny on a role the subject does not hold leaves the answer, %s', async (_n, config) => {
    const shape: IShape = {
      checks: [['read', 'user', 'org-a']],
      config,
      denied: 'peer',
      grant: ['top', 'org-b'],
      name: 'peer',
      roles: BETWEEN,
    }
    expect((await answers(shape, [deny('peer')])).filter(([, , allowed]) => !allowed)).toEqual([])
  })

  it.each(BETWEEN_CONFIGS)(
    'a deny on a condition that names a role between holds there too, %s',
    async (_n, config) => {
      const freezeWhen = (role: string): AccessControl.IPolicy => ({
        algorithm: 'deny-overrides',
        id: `freeze-${role}-when`,
        name: `Freeze ${role} (when)`,
        rules: [
          {
            actions: ['*'],
            conditions: { all: [{ field: 'subject.roles', operator: 'contains', value: role }] },
            effect: 'deny',
            id: 'd',
            priority: 0,
            resources: ['*'],
          },
          { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'rest', priority: 0, resources: ['*'] },
        ],
      })
      const shape: IShape = {
        checks: [['read', 'user', 'org-a']],
        config,
        denied: 'mid',
        grant: ['top', 'org-b'],
        name: 'when',
        roles: BETWEEN,
      }
      expect((await answers(shape, [freezeWhen('mid')])).filter(([, , allowed]) => allowed)).toEqual([])
      // Control: one that names a role the subject does not hold leaves the answer.
      expect((await answers(shape, [freezeWhen('peer')])).filter(([, , allowed]) => !allowed)).toEqual([])
    },
  )

  it('holds the inherited role nowhere its permissions do not reach', async () => {
    const [shape] = SHAPES
    const adapter = new IamMemoryAdapter({ policies: [deny('billing')], roles: shape?.roles })
    await adapter.assignRole('alice', 'member', 'org-1')
    const engine = new IamEngine({ adapter })
    expect(await engine.getEffectiveRoles('alice', 'org-3')).toEqual([])
    expect(await engine.getEffectiveRoles('alice', 'org-2')).toEqual(['org2-lead', 'billing'])
  })

  // In a cycle the assigned role's own permissions pass through the role it inherits on their way back to it, and that
  // role carries them by its own rules. So it is held where they answer, and the assigned role where the other's come
  // back to it. Neither grants more there: each carries the other's permissions, gated alike.
  it("holds the roles of a cycle where the assigned role's own permissions come back to it", async () => {
    const roles: AccessControl.IRole[] = [
      { id: 'a', inherits: ['b'], name: 'A', permissions: [{ action: 'read', resource: 'doc' }], scope: 'org-a' },
      { id: 'b', inherits: ['a'], name: 'B', permissions: [{ action: 'write', resource: 'doc' }], scope: 'org-b' },
    ]
    const adapter = new IamMemoryAdapter({ roles })
    await adapter.assignRole('alice', 'a', 'org-a')
    const engine = new IamEngine({ adapter })
    expect(await engine.getEffectiveRoles('alice', 'org-a')).toEqual(['a', 'b'])
    expect(await engine.getEffectiveRoles('alice', 'org-b')).toEqual(['b', 'a'])
    const doc = { attributes: {}, type: 'doc' }
    const answers = [
      await engine.can('alice', 'read', doc, undefined, 'org-a'),
      await engine.can('alice', 'write', doc, undefined, 'org-a'),
      await engine.can('alice', 'read', doc, undefined, 'org-b'),
      await engine.can('alice', 'write', doc, undefined, 'org-b'),
    ]
    expect(answers).toEqual([true, false, false, true])
  })

  // With no deny, a cycle answers as it did: each permission where its own role's scope, or the grant's, holds it.
  it.each([
    ['flat', {}],
    ['union', { scopeCombine: 'union', scopeMode: 'hierarchical' }],
    ['override', { scopeCombine: 'override', scopeMode: 'hierarchical' }],
  ] as const)('a cycle with no deny grants what it did, %s', async (_name, config) => {
    const adapter = new IamMemoryAdapter({ roles: CONTRACTOR })
    await adapter.assignRole('alice', 'contractor', 'org-a')
    const engine = new IamEngine({ adapter, ...config })
    const doc = { attributes: {}, type: 'doc' }
    const answers = [
      await engine.can('alice', 'delete', doc, undefined, 'org-a'),
      await engine.can('alice', 'delete', doc, undefined, 'org-b'),
      await engine.can('alice', 'read', doc, undefined, 'org-a'),
      await engine.can('alice', 'read', doc, undefined, 'org-b'),
    ]
    expect(answers).toEqual([true, true, false, true])
  })

  // A grant stored at `'*'` is held at the scope `'*'` alone, as a write refuses one and a row of 6.0.0 stays literal. So
  // nothing reaches a permission's own scope through it, and no role it inherits is held there.
  it.each(['union', 'override'] as const)(
    "holds no inherited role at a permission's own scope through a grant at '*', hierarchical, %s",
    async (scopeCombine) => {
      const roles: AccessControl.IRole[] = [
        {
          id: 'tier2',
          name: 'Tier 2',
          permissions: [{ action: 'read', resource: 'ticket', scope: 'org-2' }],
          scope: 'org-9',
        },
        { id: 'lead', inherits: ['tier2'], name: 'Lead', permissions: [] },
      ]
      const adapter = new IamMemoryAdapter({ roles })
      vi.spyOn(adapter, 'getSubjectScopedRoles').mockImplementation(async () => [{ role: 'lead', scope: '*' }])
      const engine = new IamEngine({ adapter, scopeCombine, scopeMode: 'hierarchical' })
      expect(await engine.getEffectiveRoles('alice', 'org-2')).toEqual([])
      expect(await engine.getEffectiveRoles('alice', '*')).toEqual(['lead'])
      const seen: string[][] = []
      const hooked = new IamEngine({
        adapter,
        hooks: {
          beforeEvaluate: (req) => {
            seen.push([...req.subject.roles])
            return req
          },
        },
        scopeCombine,
        scopeMode: 'hierarchical',
      })
      const subject = { attributes: {}, id: 'alice', roles: [], scopedRoles: [{ role: 'lead', scope: '*' }] }
      const ticket = { attributes: {}, id: 't1', type: 'ticket' }
      await hooked.authorize({ action: 'read', resource: ticket, scope: 'org-2', subject })
      expect(seen).toEqual([[]])
    },
  )
})

// can() and authorize() hold a subject's roles laid out alike, so a condition that reads a role or a grant by its
// place answers alike: the roles given in their places, then what each inherits, row by row for the scoped ones.
describe('can() and authorize() lay out the roles they close alike', () => {
  const catalog: AccessControl.IRole[] = [
    { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
    { id: 'reader', name: 'Reader', permissions: [] },
    { id: 'editor', inherits: ['viewer'], name: 'Editor', permissions: [] },
    { id: 'auditor', inherits: ['viewer', 'reader'], name: 'Auditor', permissions: [] },
  ]

  it('in subject.roles and subject.scopedRoles, unsorted', async () => {
    const seen: unknown[] = []
    const adapter = new IamMemoryAdapter({ roles: catalog })
    await adapter.assignRole('alice', 'editor')
    await adapter.assignRole('alice', 'auditor')
    await adapter.assignRole('alice', 'editor', 'org-1')
    await adapter.assignRole('alice', 'auditor', 'org-1')
    const engine = new IamEngine({
      adapter,
      hooks: {
        beforeEvaluate: (req) => {
          seen.push({ roles: [...req.subject.roles], scopedRoles: [...(req.subject.scopedRoles ?? [])] })
          return req
        },
      },
    })
    const post = { attributes: {}, id: 'p1', type: 'post' }
    await engine.can('alice', 'read', post, undefined, 'org-2')
    const subject = {
      attributes: {},
      id: 'alice',
      roles: ['editor', 'auditor'],
      scopedRoles: [
        { role: 'editor', scope: 'org-1' },
        { role: 'auditor', scope: 'org-1' },
      ],
    }
    await engine.authorize({ action: 'read', resource: post, scope: 'org-2', subject })
    expect(seen[0]).toEqual({
      roles: ['editor', 'auditor', 'viewer', 'reader'],
      scopedRoles: [
        { role: 'editor', scope: 'org-1' },
        { role: 'auditor', scope: 'org-1' },
        { role: 'viewer', scope: 'org-1' },
        { role: 'viewer', scope: 'org-1' },
        { role: 'reader', scope: 'org-1' },
      ],
    })
    expect(seen[1]).toEqual(seen[0])
  })

  // The probe of the audit: a deny that reads the second role held answered one way in can() and another in authorize().
  it('so a condition on subject.roles.1 answers alike', async () => {
    const secondRole: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'second-role',
      name: 'Second role',
      rules: [
        {
          actions: ['read'],
          conditions: { all: [{ field: 'subject.roles.1', operator: 'eq', value: 'viewer' }] },
          effect: 'deny',
          id: 'd',
          priority: 0,
          resources: ['post'],
        },
        { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'a', priority: 0, resources: ['*'] },
      ],
    }
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({
        assignments: { alice: ['editor', 'auditor'] },
        policies: [secondRole],
        roles: catalog,
      }),
    })
    const post = { attributes: {}, id: 'p1', type: 'post' }
    const subject = { attributes: {}, id: 'alice', roles: ['editor', 'auditor'] }
    expect(await engine.can('alice', 'read', post)).toBe(true)
    expect(await engine.authorize({ action: 'read', resource: post, subject })).toBe(true)
  })

  // An assigned role that an earlier one also inherits kept its own place in authorize(), and took its inherited place
  // in can(), so a deny on `subject.roles.1` fired in one and not the other.
  it('so does one where a role is assigned that an earlier one inherits', async () => {
    const roles: AccessControl.IRole[] = [
      { id: 'member', inherits: ['viewer'], name: 'Member', permissions: [{ action: 'read', resource: 'post' }] },
      { id: 'suspended', name: 'Suspended', permissions: [] },
      { id: 'viewer', name: 'Viewer', permissions: [] },
    ]
    const suspended: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'second-role',
      name: 'Second role',
      rules: [
        {
          actions: ['read'],
          conditions: { all: [{ field: 'subject.roles.1', operator: 'eq', value: 'suspended' }] },
          effect: 'deny',
          id: 'd',
          priority: 0,
          resources: ['post'],
        },
        { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'a', priority: 0, resources: ['*'] },
      ],
    }
    const held = ['member', 'suspended', 'viewer']
    const seen: string[][] = []
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ assignments: { alice: held }, policies: [suspended], roles }),
      hooks: { beforeEvaluate: (req) => (seen.push([...req.subject.roles]), req) },
    })
    const post = { attributes: {}, id: 'p1', type: 'post' }
    expect(await engine.can('alice', 'read', post)).toBe(false)
    expect(
      await engine.authorize({ action: 'read', resource: post, subject: { attributes: {}, id: 'alice', roles: held } }),
    ).toBe(false)
    expect(seen).toEqual([held, held])
  })

  // PERF: a role set that names no scope is not walked for the places a permission reaches. It must hold what the walk
  // holds: here, a set whose permissions name the grant's own scope, which is walked and reaches no other.
  it('for a role set that names no scope, as the walk for one that names the grant scope', async () => {
    const graph = (scope: string | undefined): AccessControl.IRole[] => {
      const grant = (action: string): AccessControl.IPermission =>
        scope === undefined ? { action, resource: 'post' } : { action, resource: 'post', scope }
      return [
        { id: 'top', inherits: ['left', 'right'], name: 'Top', permissions: [grant('publish')] },
        { id: 'left', inherits: ['base'], name: 'Left', permissions: [grant('update')] },
        { id: 'right', inherits: ['base', 'top'], name: 'Right', permissions: [grant('delete')] },
        { id: 'base', name: 'Base', permissions: [grant('read')] },
      ]
    }
    const post = { attributes: {}, id: 'p1', type: 'post' }
    const seen = async (roles: AccessControl.IRole[], scopeMode: 'flat' | 'hierarchical') => {
      const subjects: unknown[] = []
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({ roles }),
        hooks: { afterEvaluate: (req) => void subjects.push(req.subject) },
        scopeMode,
      })
      const subject = { attributes: {}, id: 'u', roles: [], scopedRoles: [{ role: 'top', scope: 'org-1' }] }
      const allowed = await engine.authorize({ action: 'read', resource: post, scope: 'org-1', subject })
      return { allowed, subjects }
    }
    for (const scopeMode of ['flat', 'hierarchical'] as const) {
      const walked = await seen(graph('org-1'), scopeMode)
      expect(walked.subjects[0], scopeMode).toMatchObject({
        roles: ['top', 'left', 'base', 'right'],
        scopedRoles: [
          { role: 'top', scope: 'org-1' },
          { role: 'left', scope: 'org-1' },
          { role: 'base', scope: 'org-1' },
          { role: 'right', scope: 'org-1' },
        ],
      })
      expect(await seen(graph(undefined), scopeMode), scopeMode).toEqual(walked)
    }
  })
})

// The roles a check evaluates are closed over `inherits` against the rows it evaluates, after `beforeEvaluate`, from
// the roles the subject held before the engine closed them. What the hook added is closed too, what it took away stays
// away, and the scoped roles are merged at the scope it leaves.
describe('the roles are closed again after beforeEvaluate, against the rows the check evaluates', () => {
  const MODES = ['production', 'development'] as const
  const post = { attributes: {}, id: 'p1', type: 'post' }
  const draft = { attributes: { draft: true }, id: 'p2', type: 'post' }
  const ladder = (): AccessControl.IRole[] => [
    { id: 'admin', name: 'Admin', permissions: [{ action: 'delete', resource: 'post' }] },
    { id: 'editor', inherits: ['admin'], name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] },
  ]
  const allowedOf = (result: boolean | AccessControl.IDecision): boolean =>
    typeof result === 'boolean' ? result : result.allowed
  const given = () => ({ attributes: {}, id: 'alice', roles: ['editor'] })
  const banOf = (role: string): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id: `ban-${role}`,
    name: `Ban ${role}`,
    rules: [{ actions: ['*'], conditions: { all: [] }, effect: 'deny', id: 'd', priority: 0, resources: ['*'] }],
    targets: { roles: [role] },
  })

  it.each(MODES.flatMap((mode) => [0, 60].map((cacheTTL) => [mode, cacheTTL] as const)))(
    'an inherits edge removed while the hook runs does not grant (%s, cacheTTL %s)',
    async (mode, cacheTTL) => {
      for (const path of ['authorize', 'can'] as const) {
        const adapter = new IamMemoryAdapter({ assignments: { alice: ['editor'] }, roles: ladder() })
        let during: (() => Promise<void>) | undefined
        const engine = new IamEngine({
          adapter,
          cacheTTL,
          hooks: {
            beforeEvaluate: async (req) => {
              const write = during
              during = undefined
              await write?.()
              return req
            },
          },
          mode,
        })
        await engine.can('alice', 'read', post)
        during = () =>
          engine.admin.saveRole({ id: 'editor', name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] })
        const allowed =
          path === 'authorize'
            ? allowedOf(await engine.authorize({ action: 'delete', resource: post, subject: given() }))
            : await engine.can('alice', 'delete', post)
        expect([path, allowed]).toEqual([path, false])
      }
    },
  )

  it.each(MODES)('an inherits edge removed while the rows load does not grant, with no hook (%s)', async (mode) => {
    for (const path of ['authorize', 'can'] as const) {
      const adapter = new IamMemoryAdapter({ assignments: { alice: ['editor'] }, roles: ladder() })
      const listRoles = adapter.listRoles.bind(adapter)
      let slow = true
      vi.spyOn(adapter, 'listRoles').mockImplementation(async (opts) => {
        const rows = await listRoles(opts)
        if (slow) {
          slow = false
          await new Promise((settle) => setTimeout(settle, 20))
        }
        return rows
      })
      const engine = new IamEngine({ adapter, cacheTTL: 60, mode })
      const inFlight =
        path === 'authorize'
          ? engine.authorize({ action: 'delete', resource: post, subject: given() }).then(allowedOf)
          : engine.can('alice', 'delete', post)
      await new Promise((settle) => setTimeout(settle, 5))
      await engine.admin.saveRole({ id: 'editor', name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] })
      expect([path, await inFlight]).toEqual([path, false])
    }
  })

  // The probe of the audit: a pushed editor got the grants of the viewer it inherits, but not the deny aimed at it.
  it.each(MODES)('a role the hook pushes is closed over what it inherits (%s)', async (mode) => {
    const roles: AccessControl.IRole[] = [
      { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
      { id: 'editor', inherits: ['viewer'], name: 'Editor', permissions: [{ action: 'update', resource: 'post' }] },
    ]
    const noDrafts: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'viewers-no-drafts',
      name: 'Viewers read no drafts',
      rules: [
        {
          actions: ['read'],
          conditions: { all: [{ field: 'resource.attributes.draft', operator: 'eq', value: true }] },
          effect: 'deny',
          id: 'd',
          priority: 0,
          resources: ['post'],
        },
        { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'a', priority: 0, resources: ['*'] },
      ],
      targets: { roles: ['viewer'] },
    }
    const seen: string[][] = []
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ policies: [noDrafts], roles }),
      hooks: {
        afterEvaluate: (req) => void seen.push([...req.subject.roles]),
        beforeEvaluate: (req) => {
          ;(req.subject.roles as string[]).push('editor')
          return req
        },
      },
      mode,
    })
    expect(await engine.can('nobody', 'read', draft)).toBe(false)
    const subject = { attributes: {}, id: 'x', roles: [] }
    expect(allowedOf(await engine.authorize({ action: 'read', resource: draft, subject }))).toBe(false)
    expect(
      Object.values(
        await engine.permissions('nobody', [{ action: 'read', resource: 'post', attributes: { draft: true } }]),
      ),
    ).toEqual([false])
    // Control: the same engine still grants what the pushed role is given.
    expect(await engine.can('nobody', 'read', post)).toBe(true)
    expect(seen[0]).toEqual(['editor', 'viewer'])
  })

  // SECURITY: a role held always brings the roles it inherits, as its rules already carry their permissions. Without
  // them a held role only skips the denies aimed at them, so a hook cannot take away a role that a role still held
  // inherits.
  it.each(MODES)('a role the hook takes away comes back when a role still held inherits it (%s)', async (mode) => {
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ assignments: { alice: ['editor'] }, roles: ladder() }),
      hooks: {
        beforeEvaluate: (req) => ({
          ...req,
          subject: { ...req.subject, roles: req.subject.roles.filter((role) => role !== 'admin') },
        }),
      },
      mode,
    })
    const subject = given()
    // The rules made of a role give it the permissions of the roles it inherits, so `editor` alone still deletes.
    expect(await engine.can('alice', 'delete', post)).toBe(true)
    expect(allowedOf(await engine.authorize({ action: 'delete', resource: post, subject }))).toBe(true)
    await engine.admin.savePolicy(banOf('admin'))
    expect(await engine.can('alice', 'delete', post)).toBe(false)
    expect(allowedOf(await engine.authorize({ action: 'delete', resource: post, subject }))).toBe(false)
  })

  // The review's case: the hook swaps the role given for one that inherits it, and a deny aims at the one given.
  it.each(MODES)('a role the hook swaps for one that inherits it is held through that one (%s)', async (mode) => {
    const roles: AccessControl.IRole[] = [
      { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
      { id: 'editor', inherits: ['viewer'], name: 'Editor', permissions: [{ action: 'update', resource: 'post' }] },
    ]
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ assignments: { alice: ['viewer'] }, policies: [banOf('viewer')], roles }),
      hooks: { beforeEvaluate: (req) => ({ ...req, subject: { ...req.subject, roles: ['editor'] } }) },
      mode,
    })
    const subject = { attributes: {}, id: 'alice', roles: ['viewer'] }
    expect(await engine.can('alice', 'update', post)).toBe(false)
    expect(allowedOf(await engine.authorize({ action: 'update', resource: post, subject }))).toBe(false)
    expect(Object.values(await engine.permissions('alice', [{ action: 'update', resource: 'post' }]))).toEqual([false])
  })

  // Control for the two above: a role nothing still held inherits stays away, and so does the deny aimed at it.
  it.each(MODES)('a role the hook takes away that nothing still held inherits stays away (%s)', async (mode) => {
    const roles: AccessControl.IRole[] = [
      ...ladder(),
      { id: 'auditor', name: 'Auditor', permissions: [{ action: 'read', resource: 'post' }] },
    ]
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({
        assignments: { alice: ['editor', 'auditor'] },
        policies: [banOf('auditor')],
        roles,
      }),
      hooks: {
        beforeEvaluate: (req) => ({
          ...req,
          subject: { ...req.subject, roles: req.subject.roles.filter((role) => role !== 'auditor') },
        }),
      },
      mode,
    })
    const subject = { attributes: {}, id: 'alice', roles: ['editor', 'auditor'] }
    expect(await engine.can('alice', 'delete', post)).toBe(true)
    expect(allowedOf(await engine.authorize({ action: 'delete', resource: post, subject }))).toBe(true)
  })

  // SECURITY: what a hook takes away is not given back, and what it leaves out is not taken away. A scoped grant is
  // merged unless the hook returns a `subject.scopedRoles` list without it, and a role merged at the scope evaluated
  // stays while the hook leaves it in `subject.roles`.
  it.each(MODES)('the scoped roles merged after the hook are those it leaves in place (%s)', async (mode) => {
    const roles: AccessControl.IRole[] = [
      { id: 'admin', name: 'Admin', permissions: [{ action: 'delete', resource: 'post' }] },
      { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
    ]
    const adapter = new IamMemoryAdapter({ roles })
    await adapter.assignRole('bob', 'admin', 'org-1')
    const subject = { attributes: {}, id: 'bob', roles: [], scopedRoles: [{ role: 'admin', scope: 'org-1' }] }
    type Hook = NonNullable<IamEngineTypes.IHooks['beforeEvaluate']>
    const withoutAdmin = (roles: readonly string[]) => roles.filter((role) => role !== 'admin')
    // Each hook sets the scope to org-1, and is called with no scope, then with org-1, where admin is merged before it.
    const hooks: [string, Hook, boolean, boolean][] = [
      [
        'leaves out the list',
        (req) => ({ ...req, scope: 'org-1', subject: { ...req.subject, scopedRoles: undefined } }),
        true,
        true,
      ],
      [
        'empties the list',
        (req) => ({ ...req, scope: 'org-1', subject: { ...req.subject, scopedRoles: [] } }),
        false,
        true,
      ],
      [
        'keeps another grant only',
        (req) => ({
          ...req,
          scope: 'org-1',
          subject: { ...req.subject, scopedRoles: [{ role: 'admin', scope: 'org-2' }] },
        }),
        false,
        true,
      ],
      [
        'empties the list and takes the role away',
        (req) => ({
          ...req,
          scope: 'org-1',
          subject: { ...req.subject, roles: withoutAdmin(req.subject.roles), scopedRoles: [] },
        }),
        false,
        false,
      ],
      [
        'takes the role away and leaves the grant',
        (req) => ({ ...req, scope: 'org-1', subject: { ...req.subject, roles: withoutAdmin(req.subject.roles) } }),
        true,
        false,
      ],
      [
        'replaces the subject',
        (req) => ({ ...req, scope: 'org-1', subject: { attributes: {}, id: 'mallory', roles: [] } }),
        false,
        false,
      ],
    ]
    for (const [label, beforeEvaluate, unscoped, scoped] of hooks) {
      const engine = new IamEngine({ adapter, hooks: { beforeEvaluate }, mode })
      for (const [scope, expected] of [
        [undefined, unscoped],
        ['org-1', scoped],
      ] as const) {
        const at = `${label} @${scope}`
        expect([at, await engine.can('bob', 'delete', post, undefined, scope)]).toEqual([at, expected])
        const answer = await engine.authorize({ action: 'delete', resource: post, scope, subject })
        expect([at, allowedOf(answer)]).toEqual([at, expected])
      }
    }
  })

  // The review's case: a scoped ban merged into the roles, and a hook that builds the subject again without its
  // scoped roles. Left out, they are not taken away, so the ban applies.
  it.each(MODES)(
    'a scoped ban applies when the hook builds the subject without its scoped roles (%s)',
    async (mode) => {
      const roles: AccessControl.IRole[] = [
        { id: 'member', name: 'Member', permissions: [{ action: 'read', resource: 'post' }] },
        { id: 'suspended', name: 'Suspended', permissions: [] },
      ]
      const adapter = new IamMemoryAdapter({ policies: [banOf('suspended')], roles })
      await adapter.assignRole('bob', 'member')
      await adapter.assignRole('bob', 'suspended', 'org-1')
      const engine = new IamEngine({
        adapter,
        hooks: {
          beforeEvaluate: (req) => ({
            ...req,
            subject: { attributes: req.subject.attributes, id: req.subject.id, roles: req.subject.roles },
          }),
        },
        mode,
      })
      expect(await engine.can('bob', 'read', post, undefined, 'org-1')).toBe(false)
      const subject = {
        attributes: {},
        id: 'bob',
        roles: ['member'],
        scopedRoles: [{ role: 'suspended', scope: 'org-1' }],
      }
      expect(allowedOf(await engine.authorize({ action: 'read', resource: post, scope: 'org-1', subject }))).toBe(false)
      // Control: in another scope the ban is not held.
      expect(await engine.can('bob', 'read', post, undefined, 'org-2')).toBe(true)
    },
  )

  // The review's case: a hook that swaps the id and keeps the role list it was handed. What the engine added for the
  // one it was handed is not the other's.
  it.each(MODES)('a subject the hook swaps in keeps none of what the engine added for the other (%s)', async (mode) => {
    const roles: AccessControl.IRole[] = [
      { id: 'admin', name: 'Admin', permissions: [{ action: 'delete', resource: 'post' }] },
      { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
    ]
    const adapter = new IamMemoryAdapter({ roles })
    await adapter.assignRole('bob', 'viewer')
    await adapter.assignRole('bob', 'admin', 'org-1')
    const subject = { attributes: {}, id: 'bob', roles: ['viewer'], scopedRoles: [{ role: 'admin', scope: 'org-1' }] }
    const keeps = new IamEngine({
      adapter,
      hooks: {
        beforeEvaluate: (req) => ({ ...req, subject: { attributes: {}, id: 'mallory', roles: req.subject.roles } }),
      },
      mode,
    })
    expect(await keeps.can('bob', 'delete', post, undefined, 'org-1')).toBe(false)
    expect(await keeps.can('bob', 'read', post, undefined, 'org-1')).toBe(true)
    const request = { action: 'delete', resource: post, scope: 'org-1', subject }
    expect(allowedOf(await keeps.authorize(request))).toBe(false)
    // Control: a list the hook makes is the swapped-in subject's own.
    const makes = new IamEngine({
      adapter,
      hooks: { beforeEvaluate: (req) => ({ ...req, subject: { attributes: {}, id: 'mallory', roles: ['admin'] } }) },
      mode,
    })
    expect(await makes.can('bob', 'delete', post, undefined, 'org-1')).toBe(true)
  })

  it.each(MODES)('a hook that returns scoped roles that are no list is refused (%s)', async (mode) => {
    const roles: AccessControl.IRole[] = [
      { id: 'admin', name: 'Admin', permissions: [{ action: 'delete', resource: 'post' }] },
    ]
    const adapter = new IamMemoryAdapter({ roles })
    await adapter.assignRole('bob', 'admin', 'org-1')
    const engine = new IamEngine({
      adapter,
      hooks: {
        beforeEvaluate: (req) => ({ ...req, subject: { ...req.subject, scopedRoles: 'admin@org-1' as never } }),
      },
      mode,
    })
    expect(await engine.can('bob', 'delete', post, undefined, 'org-1')).toBe(false)
  })

  // hooks.mdx names a hook that sets the tenant from the host. The roles held in that tenant decide, not those of the
  // scope the call named.
  it.each(MODES)('a hook that changes the scope gets the scoped roles of the scope it sets (%s)', async (mode) => {
    const roles: AccessControl.IRole[] = [
      {
        id: 'admin',
        name: 'Admin',
        permissions: [
          { action: 'delete', resource: 'post' },
          { action: 'read', resource: 'post' },
        ],
      },
      { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
    ]
    const adapter = new IamMemoryAdapter({ roles })
    await adapter.assignRole('bob', 'admin', 'org-1')
    await adapter.assignRole('bob', 'viewer', 'org-2')
    const engine = new IamEngine({
      adapter,
      hooks: {
        beforeEvaluate: (req) => ({ ...req, scope: String(req.environment?.host).split('.')[0] }),
      },
      mode,
    })
    const host = { host: 'org-2.example.com' }
    expect(await engine.can('bob', 'delete', post, host, 'org-1')).toBe(false)
    expect(await engine.can('bob', 'read', post, host, 'org-1')).toBe(true)
    expect(
      Object.values(await engine.permissions('bob', [{ action: 'delete', resource: 'post', scope: 'org-1' }], host)),
    ).toEqual([false])
    const subject = {
      attributes: {},
      id: 'bob',
      roles: [],
      scopedRoles: [
        { role: 'admin', scope: 'org-1' },
        { role: 'viewer', scope: 'org-2' },
      ],
    }
    const request = { action: 'delete', environment: host, resource: post, scope: 'org-1', subject }
    expect(allowedOf(await engine.authorize(request))).toBe(false)
    // Control: in org-1 itself the admin grant answers.
    expect(await engine.can('bob', 'delete', post, { host: 'org-1.example.com' }, 'org-2')).toBe(true)
  })

  it('explain() traces the roles the decision used, after the hook', async () => {
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ roles: ladder() }),
      hooks: {
        beforeEvaluate: (req) => {
          ;(req.subject.roles as string[]).push('editor')
          return req
        },
      },
      mode: 'development',
    })
    const trace = await engine.explain('nobody', 'delete', post)
    expect(trace.decision.allowed).toBe(true)
    expect(trace.subject.roles).toEqual(['editor', 'admin'])
  })
})

// SECURITY: a grant at `''`, at no scope, or at `null` is held nowhere: the merge never holds it. It passed the scope
// each role it inherits declares on, though, and that role was held there. Under `scopeCombine: 'override'` such a role,
// held below a ban, took the ban away.
describe('a grant held nowhere holds nothing it inherits', () => {
  const roles: AccessControl.IRole[] = [
    {
      id: 'tier2',
      name: 'Tier 2',
      permissions: [{ action: 'read', resource: 'ticket' }],
      scope: 'org-2.eu',
    },
    { id: 'lead', inherits: ['tier2'], name: 'Lead', permissions: [] },
    { id: 'banned', name: 'Banned', permissions: [] },
    { id: 'staff', name: 'Staff', permissions: [{ action: 'read', resource: 'ticket' }] },
  ]
  const ban: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'ban',
    name: 'Ban',
    rules: [{ actions: ['*'], conditions: { all: [] }, effect: 'deny', id: 'd', priority: 0, resources: ['*'] }],
    targets: { roles: ['banned'] },
  }
  const ticket = { attributes: {}, type: 'ticket' }

  // One stored at no scope is refused on load, so only `''` gets this far.
  it('stored at an empty scope, through the store', async () => {
    const adapter = new IamMemoryAdapter({ roles })
    vi.spyOn(adapter, 'getSubjectScopedRoles').mockImplementation(async () => [{ role: 'lead', scope: '' }])
    const engine = new IamEngine({ adapter, scopeCombine: 'override', scopeMode: 'hierarchical' })
    expect(await engine.getEffectiveRoles('alice', 'org-2.eu')).toEqual([])
    expect(await engine.can('alice', 'read', ticket, undefined, 'org-2.eu')).toBe(false)
  })

  it.each([
    ['with no scope', { role: 'lead' }],
    ['with a null scope', { role: 'lead', scope: null }],
    ['with an empty scope', { role: 'lead', scope: '' }],
  ] as const)('%s, handed to authorize()', async (_name, grant) => {
    const adapter = new IamMemoryAdapter({ policies: [ban], roles })
    for (const scopeCombine of ['union', 'override'] as const) {
      const engine = new IamEngine({ adapter, scopeCombine, scopeMode: 'hierarchical' })
      const subject = (more: object[]) => ({
        attributes: {},
        id: 'alice',
        roles: ['staff'],
        scopedRoles: [{ role: 'banned', scope: 'org-2' }, ...more] as IamRequest.IScopedRole[],
      })
      const request = (more: object[]) => ({
        action: 'read',
        resource: ticket,
        scope: 'org-2.eu',
        subject: subject(more),
      })
      // The ban at org-2 holds at org-2.eu, with the grant held nowhere as without it.
      expect([scopeCombine, await engine.authorize(request([grant]))]).toEqual([scopeCombine, false])
      expect([scopeCombine, await engine.authorize(request([]))]).toEqual([scopeCombine, false])
    }
  })
})
