import { beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { withoutInPlaceUpdate } from '../../../test/adapter-capabilities'
import { hasIamErrorCode, type IamError, metaOf } from '../../errors'
import type { AccessControl, IamClient, IamRequest } from '../../types'
import { IamEngine, iamFlushSharedCaches } from '../engine'
import { _resetFailOpenWarning } from '../engine.config'

// -- Test setup --

type Action = 'create' | 'read' | 'update' | 'delete' | 'publish' | 'manage'
type ResourceType = 'post' | 'comment' | 'user' | 'dashboard' | 'dashboard.users'
type RoleId = 'viewer' | 'editor' | 'admin' | 'super-admin' | 'org-editor'
type Scope = 'org-1' | 'org-2'

const viewerRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'viewer',
  name: 'Viewer',
  permissions: [
    { action: 'read', resource: 'post' },
    { action: 'read', resource: 'comment' },
  ],
}

const editorRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'editor',
  name: 'Editor',
  inherits: ['viewer'],
  permissions: [
    { action: 'create', resource: 'post' },
    { action: 'update', resource: 'post' },
    { action: 'delete', resource: 'post' },
  ],
}

const adminRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'admin',
  name: 'Admin',
  inherits: ['editor'],
  permissions: [{ action: 'manage', resource: '*' as ResourceType }],
}

const superAdminRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'super-admin',
  name: 'Super Admin',
  inherits: ['admin'],
  permissions: [{ action: '*' as Action, resource: '*' as ResourceType }],
}

const orgEditorRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'org-editor',
  name: 'Org Editor',
  scope: 'org-1',
  permissions: [
    { action: 'create', resource: 'post' },
    { action: 'update', resource: 'post' },
  ],
}

function createEngine(overrides?: {
  roles?: AccessControl.IRole[]
  assignments?: Record<string, RoleId[]>
  cacheTTL?: number
}) {
  const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
    roles: (overrides?.roles ?? [
      viewerRole,
      editorRole,
      adminRole,
      superAdminRole,
      orgEditorRole,
    ]) as AccessControl.IRole<Action, ResourceType, RoleId, Scope>[],
    assignments: overrides?.assignments ?? {
      'user-viewer': ['viewer'] as RoleId[],
      'user-editor': ['editor'] as RoleId[],
      'user-admin': ['admin'] as RoleId[],
      'user-super': ['super-admin'] as RoleId[],
      'user-org-editor': ['org-editor'] as RoleId[],
    },
  })
  // Pinned to development: these tests assert on the rich `IDecision`, and `mode` defaults to 'production'.
  return new IamEngine<Action, ResourceType, RoleId, Scope, 'development'>({
    adapter,
    cacheTTL: overrides?.cacheTTL ?? 0,
    mode: 'development',
  })
}

describe('Engine.can() - basic RBAC', () => {
  let engine: IamEngine<Action, ResourceType, RoleId, Scope, 'development'>

  beforeEach(() => {
    engine = createEngine()
  })

  it('viewer can read posts', async () => {
    expect(await engine.can('user-viewer', 'read', { type: 'post', attributes: {} })).toBe(true)
  })

  it('viewer cannot create posts', async () => {
    expect(await engine.can('user-viewer', 'create', { type: 'post', attributes: {} })).toBe(false)
  })

  it('editor can create, update, delete posts', async () => {
    expect(await engine.can('user-editor', 'create', { type: 'post', attributes: {} })).toBe(true)
    expect(await engine.can('user-editor', 'update', { type: 'post', attributes: {} })).toBe(true)
    expect(await engine.can('user-editor', 'delete', { type: 'post', attributes: {} })).toBe(true)
  })

  it('editor inherits viewer permissions (can read)', async () => {
    expect(await engine.can('user-editor', 'read', { type: 'post', attributes: {} })).toBe(true)
    expect(await engine.can('user-editor', 'read', { type: 'comment', attributes: {} })).toBe(true)
  })

  it('editor cannot manage', async () => {
    expect(await engine.can('user-editor', 'manage', { type: 'post', attributes: {} })).toBe(false)
  })

  it('admin inherits editor + viewer permissions', async () => {
    expect(await engine.can('user-admin', 'read', { type: 'post', attributes: {} })).toBe(true)
    expect(await engine.can('user-admin', 'create', { type: 'post', attributes: {} })).toBe(true)
    expect(await engine.can('user-admin', 'manage', { type: 'post', attributes: {} })).toBe(true)
  })

  it('super-admin wildcard matches any action+resource', async () => {
    expect(await engine.can('user-super', 'publish', { type: 'post', attributes: {} })).toBe(true)
    expect(await engine.can('user-super', 'delete', { type: 'user', attributes: {} })).toBe(true)
  })

  it('unknown user is denied', async () => {
    expect(await engine.can('user-nobody', 'read', { type: 'post', attributes: {} })).toBe(false)
  })
})

describe('Engine.can() - scoped RBAC', () => {
  let engine: IamEngine<Action, ResourceType, RoleId, Scope, 'development'>

  beforeEach(() => {
    engine = createEngine()
  })

  it('org-editor can create posts in their scope', async () => {
    expect(await engine.can('user-org-editor', 'create', { type: 'post', attributes: {} }, undefined, 'org-1')).toBe(
      true,
    )
  })

  it('org-editor cannot create posts in a different scope', async () => {
    expect(await engine.can('user-org-editor', 'create', { type: 'post', attributes: {} }, undefined, 'org-2')).toBe(
      false,
    )
  })

  it('org-editor cannot create posts without a scope', async () => {
    expect(await engine.can('user-org-editor', 'create', { type: 'post', attributes: {} })).toBe(false)
  })
})

describe('Engine.can() - scoped role assignments via assignRole', () => {
  it('user with scoped role assignment can act in that scope', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole, editorRole],
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })

    // Assign editor role scoped to org-1
    await adapter.assignRole('user-scoped', 'editor', 'org-1')

    // With scope org-1: should have editor permissions
    expect(await engine.can('user-scoped', 'create', { type: 'post', attributes: {} }, undefined, 'org-1')).toBe(true)
    expect(await engine.can('user-scoped', 'read', { type: 'post', attributes: {} }, undefined, 'org-1')).toBe(true)
  })

  it('user with scoped role assignment cannot act in a different scope', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole, editorRole],
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })

    await adapter.assignRole('user-scoped', 'editor', 'org-1')

    // With scope org-2: should NOT have editor permissions
    expect(await engine.can('user-scoped', 'create', { type: 'post', attributes: {} }, undefined, 'org-2')).toBe(false)
  })

  it('user with scoped role assignment cannot act without a scope', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole, editorRole],
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })

    await adapter.assignRole('user-scoped', 'editor', 'org-1')

    // Without scope: should NOT have editor permissions
    expect(await engine.can('user-scoped', 'create', { type: 'post', attributes: {} })).toBe(false)
  })

  it('global + scoped roles combine correctly', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole, editorRole],
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })

    // Global viewer + scoped editor
    await adapter.assignRole('user-mixed', 'viewer')
    await adapter.assignRole('user-mixed', 'editor', 'org-1')

    // Global read works without scope
    expect(await engine.can('user-mixed', 'read', { type: 'post', attributes: {} })).toBe(true)
    // Create requires editor, only works in org-1 scope
    expect(await engine.can('user-mixed', 'create', { type: 'post', attributes: {} }, undefined, 'org-1')).toBe(true)
    expect(await engine.can('user-mixed', 'create', { type: 'post', attributes: {} })).toBe(false)
  })
})

describe('Engine.explain() - the roles a scope added', () => {
  it.each([
    ['none when the request names no scope', undefined, []],
    ['every one the subject did not already hold', 'org-1', ['admin', 'org-editor']],
  ] as const)('%s', async (_name, scope, added) => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole, editorRole, adminRole, superAdminRole, orgEditorRole],
      assignments: { 'user-1': ['editor'] as RoleId[] },
    })
    await adapter.assignRole('user-1', 'org-editor', 'org-1')
    await adapter.assignRole('user-1', 'admin', 'org-1')
    await adapter.assignRole('user-1', 'super-admin', 'org-2')
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope, 'development'>({ adapter, mode: 'development' })
    const { subject } = await engine.explain('user-1', 'read', { type: 'post', attributes: {} }, undefined, scope)
    expect([...subject.roles].sort()).toEqual(['editor', 'viewer'])
    expect([...subject.scopedRolesApplied].sort()).toEqual(added)
  })
})

describe('Engine.can() - isOwner conditions with $subject.id', () => {
  let engine: IamEngine<Action, ResourceType, RoleId, Scope, 'development'>

  beforeEach(() => {
    const ownerEditorRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
      id: 'editor',
      name: 'Editor',
      inherits: ['viewer'],
      permissions: [
        {
          action: 'update',
          resource: 'post',
          conditions: {
            all: [{ field: 'resource.attributes.ownerId', operator: 'eq', value: '$subject.id' }],
          },
        },
        {
          action: 'delete',
          resource: 'post',
          conditions: {
            all: [{ field: 'resource.attributes.ownerId', operator: 'eq', value: '$subject.id' }],
          },
        },
      ],
    }

    engine = createEngine({
      roles: [viewerRole, ownerEditorRole],
      assignments: { 'user-editor': ['editor'] as RoleId[] },
    })
  })

  it('owner can update their own post', async () => {
    expect(
      await engine.can('user-editor', 'update', {
        type: 'post',
        id: 'post-1',
        attributes: { ownerId: 'user-editor' },
      }),
    ).toBe(true)
  })

  it("non-owner cannot update someone else's post", async () => {
    expect(
      await engine.can('user-editor', 'update', {
        type: 'post',
        id: 'post-1',
        attributes: { ownerId: 'user-other' },
      }),
    ).toBe(false)
  })

  it('owner can delete their own post', async () => {
    expect(
      await engine.can('user-editor', 'delete', {
        type: 'post',
        id: 'post-1',
        attributes: { ownerId: 'user-editor' },
      }),
    ).toBe(true)
  })
})

describe('Engine.permissions() - batch check', () => {
  let engine: IamEngine<Action, ResourceType, RoleId, Scope, 'development'>

  beforeEach(() => {
    engine = createEngine()
  })

  it('returns a IamClient.PermissionMap with correct boolean values', async () => {
    const map = await engine.permissions('user-editor', [
      { action: 'read', resource: 'post' },
      { action: 'create', resource: 'post' },
      { action: 'manage', resource: 'post' },
      { action: 'publish', resource: 'post' },
    ])

    expect(map['read:post']).toBe(true)
    expect(map['create:post']).toBe(true)
    expect(map['manage:post']).toBe(false)
    expect(map['publish:post']).toBe(false)
  })

  it.each(['production', 'development'] as const)(
    'gives every check the roles held in its scope, not only the first one there (mode: %s)',
    async (mode) => {
      const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ roles: [viewerRole, editorRole] })
      await adapter.assignRole('user-1', 'editor', 'org-1')
      const batch = new IamEngine<Action, ResourceType, RoleId, Scope, AccessControl.Mode>({ adapter, mode })
      const actions = ['create', 'update', 'publish'] as const
      const checksIn = (scope?: Scope) => actions.map((action) => ({ action, resource: 'post' as const, scope }))
      expect(await batch.permissions('user-1', [...checksIn('org-1'), ...checksIn('org-2'), ...checksIn()])).toEqual({
        '@org-1:create:post': true,
        '@org-1:publish:post': false,
        '@org-1:update:post': true,
        '@org-2:create:post': false,
        '@org-2:publish:post': false,
        '@org-2:update:post': false,
        'create:post': false,
        'publish:post': false,
        'update:post': false,
      })
    },
  )

  it('a check that fails is denied alone, wherever it stands in the batch', async () => {
    const failing = new Set(['read:post', 'update:post'])
    const batch = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter: new IamMemoryAdapter({ assignments: { 'user-1': ['editor'] }, roles: [viewerRole, editorRole] }),
      hooks: {
        beforeEvaluate: (req) => {
          if (failing.has(`${req.action}:${req.resource.type}`)) throw new Error('hook down')
          return req
        },
        onError: () => {},
      },
      mode: 'production',
    })
    const actions = ['read', 'create', 'update', 'delete', 'publish'] as const
    expect(
      await batch.permissions(
        'user-1',
        actions.map((action) => ({ action, resource: 'post' })),
      ),
    ).toEqual({
      'create:post': true,
      'delete:post': true,
      'publish:post': false,
      'read:post': false,
      'update:post': false,
    })
  })

  it('returns fail-closed all-deny map when adapter rejects', async () => {
    // A rejecting adapter must not reject the batch: every check is keyed false and onError fires once.
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    adapter.listPolicies = async () => {
      throw new Error('adapter down')
    }
    const errors: Error[] = []
    const eng = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter,
      hooks: {
        onError: (e) => {
          errors.push(e)
        },
      },
    })
    const map = await eng.permissions('user-1', [
      { action: 'read', resource: 'post' },
      { action: 'create', resource: 'post' },
    ])
    expect(map['read:post']).toBe(false)
    expect(map['create:post']).toBe(false)
    expect(errors).toHaveLength(1)
    expect(errors[0]?.message).toBe('adapter down')
  })

  it('forwards onPolicyError to evaluator for batch checks', async () => {
    // A policy that throws (oversized `matches` input) must surface via onPolicyError in a batch too.
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
      policies: [
        {
          id: 'matches-policy',
          name: 'm',
          algorithm: 'deny-overrides',
          rules: [
            {
              id: 'r',
              effect: 'allow',
              priority: 1,
              actions: ['read'],
              resources: ['post'],
              conditions: {
                all: [{ field: 'subject.attributes.bigField', operator: 'matches', value: 'safe' } as never],
              },
            },
          ],
        } as never,
      ],
      attributes: {
        // 3KB > MAX_REGEX_INPUT_LENGTH (2048) - evaluator throws.
        'user-1': { bigField: 'x'.repeat(3000) },
      },
    })
    const policyErrors: Array<{ id: string }> = []
    const eng = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter,
      hooks: {
        onPolicyError: (_err, id) => policyErrors.push({ id }),
      },
    })
    await eng.permissions('user-1', [{ action: 'read', resource: 'post' }])
    expect(policyErrors.length).toBeGreaterThan(0)
    expect(policyErrors[0]?.id).toBe('matches-policy')
  })

  it('fires onMetrics per check including failOpen signal', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [],
      assignments: { 'user-1': [] as RoleId[] },
    })
    const events: Array<{ action: string; resource: string; allowed: boolean; failOpen: boolean }> = []
    const eng = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter,
      defaultEffect: 'allow',
      allowFailOpen: true,
      hooks: {
        onMetrics: (e) =>
          events.push({ action: e.action, resource: e.resource, allowed: e.allowed, failOpen: e.failOpen }),
      },
    })
    await eng.permissions('user-1', [
      { action: 'read', resource: 'post' },
      { action: 'create', resource: 'post' },
    ])
    expect(events).toHaveLength(2)
    expect(events.every((e) => e.allowed && e.failOpen)).toBe(true)
  })

  it('telemetry:false skips per-check onMetrics emission', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [],
      assignments: { 'user-1': [] as RoleId[] },
    })
    const events: unknown[] = []
    const eng = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter,
      defaultEffect: 'allow',
      allowFailOpen: true,
      hooks: { onMetrics: (e) => events.push(e) },
    })
    await eng.permissions(
      'user-1',
      [
        { action: 'read', resource: 'post' },
        { action: 'create', resource: 'post' },
      ],
      undefined,
      { telemetry: false },
    )
    expect(events).toHaveLength(0)
  })
})

describe('Engine.check() - detailed decision', () => {
  let engine: IamEngine<Action, ResourceType, RoleId, Scope, 'development'>

  beforeEach(() => {
    engine = createEngine()
  })

  it('returns a full AccessControl.IDecision object', async () => {
    const decision = await engine.check('user-viewer', 'read', { type: 'post', attributes: {} })
    expect(decision.allowed).toBe(true)
    expect(decision.effect).toBe('allow')
    expect(typeof decision.reason).toBe('string')
    expect(decision.reason.length).toBeGreaterThan(0)
    expect(decision.duration).toBeGreaterThanOrEqual(0)
    expect(decision.timestamp).toBeGreaterThan(0)
  })
})

describe('Engine.admin - CRUD operations', () => {
  it('saveRole / listRoles', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>()
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })

    await engine.admin.saveRole(viewerRole)
    const roles = await engine.admin.listRoles()
    expect(roles).toHaveLength(1)
    expect(roles[0]).toEqual(viewerRole)
  })

  it('assignRole / revokeRole', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ roles: [viewerRole] })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })

    await engine.admin.assignRole('user-new', 'viewer')
    expect(await engine.can('user-new', 'read', { type: 'post', attributes: {} })).toBe(true)

    await engine.admin.revokeRole('user-new', 'viewer')
    engine.cache.invalidate()
    expect(await engine.can('user-new', 'read', { type: 'post', attributes: {} })).toBe(false)
  })

  it('updateAssignmentScope moves a grant to a new scope via the adapter (memory: in place)', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ roles: [editorRole] })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })

    await engine.admin.assignRole('user-moved', 'editor', 'org-1')
    await engine.admin.updateAssignmentScope('user-moved', 'editor', 'org-1', 'org-2')

    const scoped = await adapter.getSubjectScopedRoles?.('user-moved')
    expect(scoped).toEqual([{ role: 'editor', scope: 'org-2' }])
  })

  it('updateAssignmentScope falls back to revoke + assign when the adapter has no in-place update', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ roles: [editorRole] })
    withoutInPlaceUpdate(adapter)
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })

    await engine.admin.assignRole('user-fallback', 'editor', 'org-1')
    await engine.admin.updateAssignmentScope('user-fallback', 'editor', 'org-1', 'org-2')

    const scoped = await adapter.getSubjectScopedRoles?.('user-fallback')
    expect(scoped).toEqual([{ role: 'editor', scope: 'org-2' }])
  })

  it('updateAssignmentScope invalidates the subject cache so a subsequent can() sees the new scope', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ roles: [editorRole] })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60_000 })

    await engine.admin.assignRole('user-cache', 'editor', 'org-1')
    await engine.can('user-cache', 'create', { type: 'post', attributes: {} }, undefined, 'org-1')

    await engine.admin.updateAssignmentScope('user-cache', 'editor', 'org-1', 'org-2')

    expect(await engine.can('user-cache', 'create', { type: 'post', attributes: {} }, undefined, 'org-1')).toBe(false)
    expect(await engine.can('user-cache', 'create', { type: 'post', attributes: {} }, undefined, 'org-2')).toBe(true)
  })

  it('savePolicy / deletePolicy', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>()
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })

    const policy: AccessControl.IPolicy<Action, ResourceType, RoleId> = {
      id: 'test-policy',
      name: 'Test',
      algorithm: 'deny-overrides',
      rules: [],
    }
    await engine.admin.savePolicy(policy)
    const policies = await engine.admin.listPolicies()
    expect(policies).toHaveLength(1)
    // `version: 1` is filled in on the write path so all six adapters return
    // one shape for one write; see the compliance suite's shape pins.
    expect(policies[0]).toEqual({ ...policy, version: 1 })

    await engine.admin.deletePolicy('test-policy')
    expect(await engine.admin.listPolicies()).toEqual([])
  })

  it('setAttributes / getAttributes', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>()
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })

    await engine.admin.setAttributes('user-1', { department: 'engineering', level: 5 })
    const attrs = await engine.admin.getAttributes('user-1')
    expect(attrs).toEqual({ department: 'engineering', level: 5 })
  })

  describe('export / import (F2)', () => {
    it('export round-trips through import in merge mode', async () => {
      const policy: AccessControl.IPolicy<Action, ResourceType, RoleId> = {
        id: 'p1',
        name: 'P1',
        algorithm: 'deny-overrides',
        rules: [
          { id: 'r', effect: 'allow', priority: 0, actions: ['read'], resources: ['post'], conditions: { all: [] } },
        ],
      }
      const sourceAdapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
        policies: [policy],
        roles: [viewerRole],
      })
      const sourceEngine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter: sourceAdapter, cacheTTL: 0 })
      const snapshot = await sourceEngine.admin.export()
      expect(snapshot.schemaVersion).toBe(1)
      expect(snapshot.policies).toHaveLength(1)
      expect(snapshot.roles).toHaveLength(1)

      const destAdapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>()
      const destEngine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter: destAdapter, cacheTTL: 0 })
      const result = await destEngine.admin.import(snapshot)
      expect(result.policiesAdded).toBe(1)
      expect(result.rolesAdded).toBe(1)
      expect(result.policiesDeleted).toBe(0)
      expect(result.rolesDeleted).toBe(0)
      expect(await destEngine.admin.listPolicies()).toEqual(snapshot.policies)
      expect(await destEngine.admin.listRoles()).toEqual(snapshot.roles)
    })

    it('replace mode deletes existing rows not present in snapshot', async () => {
      const existingPolicy: AccessControl.IPolicy<Action, ResourceType, RoleId> = {
        id: 'old',
        name: 'old',
        algorithm: 'deny-overrides',
        rules: [],
      }
      const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
        policies: [existingPolicy],
        roles: [viewerRole, editorRole],
      })
      const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })
      const snapshot: EngineSnapshot = {
        schemaVersion: 1,
        exportedAt: new Date().toISOString(),
        policies: [],
        roles: [viewerRole],
      }
      const result = await engine.admin.import(snapshot, { mode: 'replace' })
      expect(result.policiesDeleted).toBe(1)
      expect(result.rolesDeleted).toBe(1)
      expect(await engine.admin.listPolicies()).toEqual([])
      expect((await engine.admin.listRoles()).map((r) => r.id)).toEqual(['viewer'])
    })

    it('rejects unknown schemaVersion before writing anything', async () => {
      const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ roles: [viewerRole] })
      const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })
      const bad = { schemaVersion: 99, exportedAt: '', policies: [], roles: [] } as unknown as EngineSnapshot
      const err = await engine.admin.import(bad).then(
        () => {
          throw new Error('expected import() to throw')
        },
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_ENGINE_SNAPSHOT_VERSION_UNSUPPORTED')).toBe(true)
      // Verify nothing was deleted.
      expect((await engine.admin.listRoles()).map((r) => r.id)).toEqual(['viewer'])
    })
  })
})

type EngineSnapshot = {
  schemaVersion: 1
  exportedAt: string
  policies: AccessControl.IPolicy<Action, ResourceType, RoleId>[]
  roles: AccessControl.IRole<Action, ResourceType, RoleId, Scope>[]
}

describe('Engine - ABAC policies', () => {
  it('explicit deny policy blocks access', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [editorRole, viewerRole],
      assignments: { 'user-editor': ['editor'] as RoleId[] },
      policies: [
        {
          id: 'deny-weekends',
          name: 'Deny on weekends',
          algorithm: 'deny-overrides',
          rules: [
            {
              id: 'r-deny-all',
              effect: 'deny',
              priority: 100,
              actions: ['*'] as (Action | '*')[],
              resources: ['*'] as (ResourceType | '*')[],
              conditions: { all: [] }, // always matches
            },
          ],
        },
      ],
    })

    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })
    expect(await engine.can('user-editor', 'read', { type: 'post', attributes: {} })).toBe(false)
  })
})

describe('Engine - per-policy combining algorithm', () => {
  it('allow-overrides policy allows even when deny rule also matches', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-viewer': ['viewer'] as RoleId[] },
      policies: [
        {
          id: 'allow-overrides-policy',
          name: 'Allow Overrides',
          algorithm: 'allow-overrides',
          rules: [
            {
              id: 'r-deny',
              effect: 'deny',
              priority: 10,
              actions: ['read'] as Action[],
              resources: ['post'] as ResourceType[],
              conditions: { all: [] },
            },
            {
              id: 'r-allow',
              effect: 'allow',
              priority: 10,
              actions: ['read'] as Action[],
              resources: ['post'] as ResourceType[],
              conditions: { all: [] },
            },
          ],
        },
      ],
    })

    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })
    // With allow-overrides, the allow rule should win
    expect(await engine.can('user-viewer', 'read', { type: 'post', attributes: {} })).toBe(true)
  })

  it('deny-overrides policy denies even when allow rule also matches', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-viewer': ['viewer'] as RoleId[] },
      policies: [
        {
          id: 'deny-overrides-policy',
          name: 'Deny Overrides',
          algorithm: 'deny-overrides',
          rules: [
            {
              id: 'r-allow',
              effect: 'allow',
              priority: 10,
              actions: ['read'] as Action[],
              resources: ['post'] as ResourceType[],
              conditions: { all: [] },
            },
            {
              id: 'r-deny',
              effect: 'deny',
              priority: 10,
              actions: ['read'] as Action[],
              resources: ['post'] as ResourceType[],
              conditions: { all: [] },
            },
          ],
        },
      ],
    })

    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })
    // With deny-overrides, the deny rule should win -- blocking access
    expect(await engine.can('user-viewer', 'read', { type: 'post', attributes: {} })).toBe(false)
  })
})

describe('Engine - role inheritance cycle protection', () => {
  it('handles circular inheritance without infinite loop', async () => {
    const roleA: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
      id: 'viewer' as RoleId,
      name: 'AccessControl.IRole A',
      inherits: ['editor'],
      permissions: [{ action: 'read', resource: 'post' }],
    }
    const roleB: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
      id: 'editor' as RoleId,
      name: 'AccessControl.IRole B',
      inherits: ['viewer'],
      permissions: [{ action: 'create', resource: 'post' }],
    }

    const engine = createEngine({
      roles: [roleA, roleB],
      assignments: { 'user-cycle': ['viewer'] as RoleId[] },
    })

    // Should not hang, and should have both permissions
    expect(await engine.can('user-cycle', 'read', { type: 'post', attributes: {} })).toBe(true)
    expect(await engine.can('user-cycle', 'create', { type: 'post', attributes: {} })).toBe(true)
  })
})

describe('Engine - hooks', () => {
  it('beforeEvaluate hook can modify the request', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-viewer': ['viewer'] as RoleId[] },
    })

    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter,
      cacheTTL: 0,
      hooks: {
        beforeEvaluate: (req) => ({
          ...req,
          action: 'read' as Action, // Force action to read
        }),
      },
    })

    // Even though we ask for 'create', the hook changes it to 'read'
    expect(await engine.can('user-viewer', 'create', { type: 'post', attributes: {} })).toBe(true)
  })

  it('onDeny hook is called on denied requests', async () => {
    let denyCalled = false
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-viewer': ['viewer'] as RoleId[] },
    })

    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter,
      cacheTTL: 0,
      hooks: {
        onDeny: () => {
          denyCalled = true
        },
      },
    })

    await engine.can('user-viewer', 'delete', { type: 'post', attributes: {} })
    expect(denyCalled).toBe(true)
  })

  it('onError hook is called on evaluation errors', async () => {
    let errorCaught: Error | null = null
    const brokenAdapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>()
    // Make listPolicies throw
    brokenAdapter.listPolicies = () => {
      throw new Error('DB connection failed')
    }

    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter: brokenAdapter,
      cacheTTL: 0,
      hooks: {
        onError: (err) => {
          errorCaught = err
        },
      },
    })

    const result = await engine.can('user-1', 'read', { type: 'post', attributes: {} })
    expect(result).toBe(false)
    expect(errorCaught).toBeInstanceOf(Error)
    expect(errorCaught!.message).toBe('DB connection failed')
  })

  it('onMetrics hook fires once per evaluation with primitive payload', async () => {
    const events: Array<{ subjectId: string; allowed: boolean; mode: string }> = []
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-viewer': ['viewer'] as RoleId[] },
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope, 'development'>({
      adapter,
      cacheTTL: 0,
      mode: 'development',
      hooks: {
        onMetrics: (e) => events.push({ subjectId: e.subjectId, allowed: e.allowed, mode: e.mode }),
      },
    })

    await engine.can('user-viewer', 'read', { type: 'post', attributes: {} })
    await engine.can('user-viewer', 'delete', { type: 'post', attributes: {} })

    expect(events).toEqual([
      { subjectId: 'user-viewer', allowed: true, mode: 'development' },
      { subjectId: 'user-viewer', allowed: false, mode: 'development' },
    ])
  })

  it('onMetrics fires in production mode and reports mode="production"', async () => {
    let captured: string | undefined
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-viewer': ['viewer'] as RoleId[] },
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope, 'production'>({
      adapter,
      mode: 'production',
      cacheTTL: 0,
      hooks: {
        onMetrics: (e) => {
          captured = e.mode
        },
      },
    })
    await engine.can('user-viewer', 'read', { type: 'post', attributes: {} })
    expect(captured).toBe('production')
  })
})

describe('Engine - stats', () => {
  it('exposes hit / miss / size per cache', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    // Under 'first-applicable' there is no table, so each check reads the merged policies.
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope, 'development'>({
      adapter,
      cacheTTL: 60,
      mode: 'development',
      policyCombine: 'first-applicable',
    })

    // First call: every cache misses then populates.
    await engine.can('user-1', 'read', { type: 'post', attributes: {} })
    let s = engine.stats.get()
    expect(s.policies.misses).toBeGreaterThan(0)
    expect(s.policies.size).toBe(1)
    expect(s.mergedPolicies.misses).toBeGreaterThan(0)

    // Second call: merged policies + subjects should hit; underlying caches
    // are reached only on merged-miss so their hit counters stay low.
    await engine.can('user-1', 'read', { type: 'post', attributes: {} })
    s = engine.stats.get()
    expect(s.mergedPolicies.hits).toBeGreaterThan(0)
    expect(s.subjects.hits).toBeGreaterThan(0)
  })

  // Only the interpreter's rules quote a role's `name`, and building them is work for every permission of every role.
  it.each([
    ['production', 0],
    ['development', 1],
  ] as const)('in %s a check turns the roles into rules %i times', async (mode, times) => {
    let names = 0
    const counted = {
      ...viewerRole,
      permissions: viewerRole.permissions.slice(0, 1),
      get name() {
        names++
        return 'Viewer'
      },
    }
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    adapter.listRoles = async () => [counted]
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope, AccessControl.Mode>({ adapter, mode })
    await engine.preload()
    expect(await engine.can('user-1', 'read', { type: 'post', attributes: {} })).toBe(true)
    await engine.permissions('user-1', [{ action: 'read', resource: 'post' }])
    expect(names).toBe(times)
  })

  it('resetStats zeroes counters', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60 })
    await engine.can('user-1', 'read', { type: 'post', attributes: {} })
    engine.stats.reset()
    const s = engine.stats.get()
    expect(s.policies.hits + s.policies.misses).toBe(0)
    expect(s.subjects.hits + s.subjects.misses).toBe(0)
  })
})

describe('Engine - empty RBAC + explicit ABAC allow', () => {
  it('engine.can returns the ABAC decision when no roles are assigned', async () => {
    // Empty RBAC must not contribute a default-deny that short-circuits the
    // AND combine when an explicit ABAC policy allows the action.
    const publicReadPolicy: AccessControl.IPolicy = {
      id: 'public-read',
      name: 'Public Read',
      algorithm: 'deny-overrides',
      rules: [
        { id: 'r1', effect: 'allow', priority: 10, actions: ['read'], resources: ['post'], conditions: { all: [] } },
      ],
    }
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      policies: [publicReadPolicy] as never,
      roles: [],
      assignments: {},
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter })

    expect(await engine.can('anon-user', 'read', { type: 'post', attributes: {} })).toBe(true)
  })
})

describe('Engine - construction guards', () => {
  it("throws when mode='production' is combined with policyCombine='first-applicable'", () => {
    // The table keeps no order between policies, so first-applicable would degrade to AND. The constructor refuses it
    // at boot rather than at request time.
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({})
    expect(
      () =>
        new IamEngine<Action, ResourceType, RoleId, Scope, 'production'>({
          adapter,
          mode: 'production',
          policyCombine: 'first-applicable',
        }),
    ).toThrow('IAM_ENGINE_POLICY_COMBINE_INCOMPATIBLE')
  })

  it("accepts mode='production' with policyCombine='and' (default)", () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({})
    expect(
      () =>
        new IamEngine<Action, ResourceType, RoleId, Scope, 'production'>({
          adapter,
          mode: 'production',
        }),
    ).not.toThrow()
  })

  it("accepts mode='production' with policyCombine='allow-overrides'", () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({})
    expect(
      () =>
        new IamEngine<Action, ResourceType, RoleId, Scope, 'production'>({
          adapter,
          mode: 'production',
          policyCombine: 'allow-overrides',
        }),
    ).not.toThrow()
  })

  it("refuses defaultEffect='allow' in production without explicit opt-in (N7)", () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({})
    expect(
      () =>
        new IamEngine<Action, ResourceType, RoleId, Scope, 'production'>({
          adapter,
          mode: 'production',
          defaultEffect: 'allow',
        }),
    ).toThrow('IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED')
  })

  it("accepts defaultEffect='allow' in production with allowFailOpen: true", () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({})
    expect(
      () =>
        new IamEngine<Action, ResourceType, RoleId, Scope, 'production'>({
          adapter,
          mode: 'production',
          defaultEffect: 'allow',
          allowFailOpen: true,
        }),
    ).not.toThrow()
  })

  it("refuses defaultEffect='allow' in development without opt-in (P0)", () => {
    // SECURITY: fail-open needs the same opt-in in every mode; allow-by-default hides corrupt policies.
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({})
    expect(() => new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, defaultEffect: 'allow' })).toThrow(
      'IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED',
    )
  })

  it("accepts defaultEffect='allow' in development with allowFailOpen: true", () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({})
    expect(
      () =>
        new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, defaultEffect: 'allow', allowFailOpen: true }),
    ).not.toThrow()
  })

  it("warns at construction when defaultEffect: 'allow' is opted in", () => {
    // Latched per process; the tests above built fail-open engines too.
    _resetFailOpenWarning()
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({})
    const warnings: string[] = []
    const originalWarn = console.warn
    console.warn = (...args: unknown[]) => {
      warnings.push(args.map(String).join(' '))
    }
    try {
      new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, defaultEffect: 'allow', allowFailOpen: true })
    } finally {
      console.warn = originalWarn
    }
    expect(warnings.some((w) => /fail-open/i.test(w))).toBe(true)
  })

  it('onMetrics receives failOpen=true when verdict came from defaultEffect fallback', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [],
      assignments: { 'user-1': [] as RoleId[] },
    })
    const events: Array<{ allowed: boolean; failOpen: boolean }> = []
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter,
      defaultEffect: 'allow',
      allowFailOpen: true,
      hooks: { onMetrics: (e) => events.push({ allowed: e.allowed, failOpen: e.failOpen }) },
    })
    await engine.can('user-1', 'read', { type: 'post', attributes: {} })
    expect(events).toHaveLength(1)
    expect(events[0]).toEqual({ allowed: true, failOpen: true })
  })

  it('onMetrics receives failOpen=false when verdict came from an explicit allow rule', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    const events: Array<{ allowed: boolean; failOpen: boolean }> = []
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter,
      hooks: { onMetrics: (e) => events.push({ allowed: e.allowed, failOpen: e.failOpen }) },
    })
    await engine.can('user-1', 'read', { type: 'post', attributes: {} })
    expect(events).toHaveLength(1)
    expect(events[0]).toEqual({ allowed: true, failOpen: false })
  })

  it('onMetrics throw does not escape authorize', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    const consoleErr = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({
        adapter,
        hooks: {
          onMetrics: () => {
            throw new Error('metrics-client-down')
          },
        },
      })
      // Must resolve to the underlying allow, not throw the metrics error.
      await expect(engine.can('user-1', 'read', { type: 'post', attributes: {} })).resolves.toBe(true)
      // The throw should have been logged via console.error.
      expect(consoleErr).toHaveBeenCalled()
    } finally {
      consoleErr.mockRestore()
    }
  })

  it('afterEvaluate throw does not rewrite allow -> deny', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    const consoleErr = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const engine = new IamEngine<Action, ResourceType, RoleId, Scope, 'development'>({
        adapter,
        mode: 'development',
        hooks: {
          afterEvaluate: () => {
            throw new Error('telemetry-bug')
          },
        },
      })
      // Decision must remain allow despite hook throw.
      const decision = await engine.check('user-1', 'read', { type: 'post', attributes: {} })
      expect(decision.allowed).toBe(true)
      expect(consoleErr).toHaveBeenCalled()
    } finally {
      consoleErr.mockRestore()
    }
  })

  it('onDeny throw does not rewrite deny -> throw', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    const consoleErr = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const engine = new IamEngine<Action, ResourceType, RoleId, Scope, 'development'>({
        adapter,
        mode: 'development',
        hooks: {
          onDeny: () => {
            throw new Error('audit-down')
          },
        },
      })
      const decision = await engine.check('user-1', 'create', { type: 'post', attributes: {} })
      expect(decision.allowed).toBe(false)
      expect(consoleErr).toHaveBeenCalled()
    } finally {
      consoleErr.mockRestore()
    }
  })
})

describe('Engine - DoS bounds at load time (B5)', () => {
  it('routes to deny + onError when adapter returns more policies than maxPolicies', async () => {
    const policies: AccessControl.IPolicy<Action, ResourceType, RoleId>[] = Array.from({ length: 5 }, (_, i) => ({
      id: `p${i}`,
      name: `P${i}`,
      algorithm: 'deny-overrides',
      rules: [],
    }))
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ policies })
    const errors: Error[] = []
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter,
      maxPolicies: 2,
      cacheTTL: 0,
      hooks: {
        onError: (e) => {
          errors.push(e)
        },
      },
    })
    expect(await engine.can('u', 'read', { type: 'post', attributes: {} })).toBe(false)
    expect(hasIamErrorCode(errors[0], 'IAM_ENGINE_ROW_CAP_EXCEEDED')).toBe(true)
  })

  it('routes to deny + onError when adapter returns more roles than maxRoles', async () => {
    const roles: AccessControl.IRole<Action, ResourceType, RoleId, Scope>[] = Array.from({ length: 5 }, (_, i) => ({
      id: `r${i}` as RoleId,
      name: `R${i}`,
      permissions: [],
    }))
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ roles, assignments: {} })
    const errors: Error[] = []
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter,
      maxRoles: 2,
      cacheTTL: 0,
      hooks: {
        onError: (e) => {
          errors.push(e)
        },
      },
    })
    expect(await engine.can('u', 'read', { type: 'post', attributes: {} })).toBe(false)
    expect(hasIamErrorCode(errors[0], 'IAM_ENGINE_ROW_CAP_EXCEEDED')).toBe(true)
  })
})

describe('Engine - Indeterminate on malformed policy (B4)', () => {
  // SECURITY: a policy too malformed to evaluate is Indeterminate, not NotApplicable; skipping it would let a
  // corrupt or attacker-supplied policy row disable itself.
  it('a throwing policy casts its defaultEffect vote instead of being skipped', async () => {
    const goodPolicy: AccessControl.IPolicy<Action, ResourceType, RoleId> = {
      id: 'good',
      name: 'good',
      algorithm: 'deny-overrides',
      rules: [
        { id: 'r', effect: 'allow', priority: 0, actions: ['read'], resources: ['post'], conditions: { all: [] } },
      ],
    }
    const badPolicy = {
      id: 'bad',
      name: 'bad',
      algorithm: 'deny-overrides',
    } as unknown as AccessControl.IPolicy<Action, ResourceType, RoleId>
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      policies: [badPolicy, goodPolicy],
    })
    const errors: Array<{ msg: string; id: string }> = []
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter,
      cacheTTL: 0,
      hooks: { onPolicyError: (err, id) => errors.push({ msg: err.message, id }) },
    })
    expect(await engine.can('u', 'read', { type: 'post', attributes: {} })).toBe(false)
    expect(errors).toHaveLength(1)
    expect(errors[0]?.id).toBe('bad')
  })
})

describe('Engine - cache invalidation', () => {
  it('invalidate() clears caches and reflects new data', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter })

    // First check caches the result
    expect(await engine.can('user-1', 'read', { type: 'post', attributes: {} })).toBe(true)

    // Assign editor role directly through adapter. The role is saved first:
    // `assignRole` refuses a role id nothing is stored under.
    await adapter.saveRole(editorRole)
    await adapter.assignRole('user-1', 'editor' as RoleId)

    // The cached subject only has viewer; invalidation picks up the new role.
    engine.cache.invalidate()
    expect(await engine.can('user-1', 'create', { type: 'post', attributes: {} })).toBe(true)
  })

  // A policy with a wildcard is kept whole and its rules are indexed, so it has an index to go stale.
  it.each(['read', '*'])('invalidatePolicies() sees a rule on %j that the adapter edits in place', async (action) => {
    const lock: AccessControl.IPolicy = {
      id: 'lock',
      name: 'Lock',
      algorithm: 'deny-overrides',
      rules: [
        { id: 'r', effect: 'deny', priority: 1, actions: [action], resources: ['comment'], conditions: { all: [] } },
      ],
    }
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    adapter.listPolicies = async () => [lock] as AccessControl.IPolicy<Action, ResourceType, RoleId>[]
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter })
    expect(await engine.can('user-1', 'read', { type: 'post', attributes: {} })).toBe(true)

    Object.assign(lock.rules[0]!, { resources: ['post'] })
    engine.cache.invalidatePolicies()
    expect(await engine.can('user-1', 'read', { type: 'post', attributes: {} })).toBe(false)
  })

  // Saving the role again is how an admin repairs such a row.
  it.each([
    ['is `null`', null],
    ['has a number for `inherits`', { id: 'broken', name: 'Broken', inherits: 5, permissions: [] }],
  ])('admin.saveRole() finishes while a stored role %s', async (_name, broken) => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole, editorRole],
      assignments: { 'user-1': ['editor'] as RoleId[] },
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter })
    expect(await engine.can('user-1', 'read', { type: 'post', attributes: {} })).toBe(true)

    const listRoles = adapter.listRoles.bind(adapter)
    adapter.listRoles = async () => [...(await listRoles()), broken as unknown as typeof viewerRole]
    engine.cache.invalidate()
    expect(await engine.can('user-1', 'read', { type: 'post', attributes: {} })).toBe(false)

    // `editor` had `read` from `viewer` alone.
    await engine.admin.saveRole({ ...editorRole, inherits: [] })
    adapter.listRoles = listRoles
    engine.cache.invalidate()
    expect(await engine.can('user-1', 'read', { type: 'post', attributes: {} })).toBe(false)
    expect(await engine.can('user-1', 'create', { type: 'post', attributes: {} })).toBe(true)
  })

  it('invalidateRoles(roleId) keeps subjects without that role cached', async () => {
    // Two subjects: only one holds the role we're about to mutate.
    // The unrelated subject's cache entry must survive.
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole, editorRole],
      assignments: {
        'user-viewer-only': ['viewer'] as RoleId[],
        'user-editor': ['editor'] as RoleId[],
      },
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60 })

    // Warm subject cache for both.
    expect(await engine.can('user-viewer-only', 'read', { type: 'post', attributes: {} })).toBe(true)
    expect(await engine.can('user-editor', 'read', { type: 'post', attributes: {} })).toBe(true)

    // Spy on adapter.getSubjectRoles via call counting.
    let viewerCalls = 0
    let editorCalls = 0
    const origGetRoles = adapter.getSubjectRoles.bind(adapter)
    adapter.getSubjectRoles = async (id) => {
      if (id === 'user-viewer-only') viewerCalls++
      if (id === 'user-editor') editorCalls++
      return origGetRoles(id)
    }

    // Mutate the editor role; only editor-holders should be evicted.
    engine.cache.invalidateRoles('editor' as RoleId)

    await engine.can('user-viewer-only', 'read', { type: 'post', attributes: {} })
    await engine.can('user-editor', 'read', { type: 'post', attributes: {} })

    expect(viewerCalls).toBe(0) // still cached
    expect(editorCalls).toBe(1) // evicted, re-fetched
  })

  it('invalidateRoles() with no arg falls back to clearing the entire subject cache', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60 })

    expect(await engine.can('user-1', 'read', { type: 'post', attributes: {} })).toBe(true)

    let calls = 0
    const orig = adapter.getSubjectRoles.bind(adapter)
    adapter.getSubjectRoles = async (id) => {
      calls++
      return orig(id)
    }

    engine.cache.invalidateRoles()
    await engine.can('user-1', 'read', { type: 'post', attributes: {} })
    expect(calls).toBe(1)
  })

  it('single-flight: concurrent cold-start checks fan in to one adapter load', async () => {
    // 50 parallel can() calls on a fresh engine must hit listPolicies/listRoles once each.
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    let policyCalls = 0
    let roleCalls = 0
    const origPolicies = adapter.listPolicies.bind(adapter)
    const origRoles = adapter.listRoles.bind(adapter)
    adapter.listPolicies = async () => {
      policyCalls++
      // Force async gap so concurrent callers all see in-flight state.
      await new Promise((r) => setTimeout(r, 0))
      return origPolicies()
    }
    adapter.listRoles = async () => {
      roleCalls++
      await new Promise((r) => setTimeout(r, 0))
      return origRoles()
    }

    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60 })
    const promises = Array.from({ length: 50 }, () => engine.can('user-1', 'read', { type: 'post', attributes: {} }))
    const results = await Promise.all(promises)
    expect(results.every((r) => r === true)).toBe(true)
    expect(policyCalls).toBe(1)
    expect(roleCalls).toBe(1)
  })

  it('single-flight: concurrent subject resolves fan in to one fetch per subject', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole, editorRole],
      assignments: {
        'user-a': ['viewer'] as RoleId[],
        'user-b': ['editor'] as RoleId[],
      },
    })
    const counts = new Map<string, number>()
    const orig = adapter.getSubjectRoles.bind(adapter)
    adapter.getSubjectRoles = async (id) => {
      counts.set(id, (counts.get(id) ?? 0) + 1)
      await new Promise((r) => setTimeout(r, 0))
      return orig(id)
    }

    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60 })
    await Promise.all([
      engine.can('user-a', 'read', { type: 'post', attributes: {} }),
      engine.can('user-a', 'read', { type: 'post', attributes: {} }),
      engine.can('user-b', 'read', { type: 'post', attributes: {} }),
      engine.can('user-a', 'read', { type: 'post', attributes: {} }),
      engine.can('user-b', 'read', { type: 'post', attributes: {} }),
    ])
    expect(counts.get('user-a')).toBe(1)
    expect(counts.get('user-b')).toBe(1)
  })

  it('invalidatePolicies() mid-flight: pending load does not write stale cache', async () => {
    // Narrow invalidator must clear its in-flight slot, mirroring the broad
    // invalidate() guard below.
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60 })
    const origPolicies = adapter.listPolicies.bind(adapter)
    adapter.listPolicies = async () => {
      await new Promise((r) => setTimeout(r, 5))
      return origPolicies()
    }
    const pending = engine.can('user-1', 'read', { type: 'post', attributes: {} })
    engine.cache.invalidatePolicies()
    await pending
    // Engine still resolves correctly after the narrow invalidate races the loader.
    expect(await engine.can('user-1', 'read', { type: 'post', attributes: {} })).toBe(true)
  })

  it('invalidateRoles() mid-flight: pending load does not write stale cache', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60 })
    const origRoles = adapter.listRoles.bind(adapter)
    adapter.listRoles = async () => {
      await new Promise((r) => setTimeout(r, 5))
      return origRoles()
    }
    const pending = engine.can('user-1', 'read', { type: 'post', attributes: {} })
    engine.cache.invalidateRoles()
    await pending
    expect(await engine.can('user-1', 'read', { type: 'post', attributes: {} })).toBe(true)
  })

  it('per-Engine caches isolate matches/path cache from other engines (DEBT-6)', async () => {
    // Two engines, two requests, each with its own caches. Tenant A
    // flooding its regex pool cannot evict tenant B's hot entries.
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    const engineA = new IamEngine<Action, ResourceType, RoleId, Scope, 'development'>({
      adapter,
      cacheTTL: 60,
      mode: 'development',
    })
    const engineB = new IamEngine<Action, ResourceType, RoleId, Scope, 'development'>({
      adapter,
      cacheTTL: 60,
      mode: 'development',
    })
    // Reach into private caches for assertion only.
    const a = (engineA as unknown as { _caches: { regex: Map<string, RegExp>; path: Map<string, string[] | null> } })
      ._caches
    const b = (engineB as unknown as { _caches: { regex: Map<string, RegExp>; path: Map<string, string[] | null> } })
      ._caches
    expect(a).not.toBe(b)
    expect(a.regex).not.toBe(b.regex)
    expect(a.path).not.toBe(b.path)
    // Eval against both - populate path caches.
    await engineA.can('user-1', 'read', { type: 'post', attributes: {} })
    await engineB.can('user-1', 'read', { type: 'post', attributes: {} })
    // Each engine's path cache populated with its own segments.
    expect(a.path.size).toBeGreaterThan(0)
    expect(b.path.size).toBeGreaterThan(0)
  })

  // PERF: explain() read with no caches of its own compiled every `matches` pattern again on each call, and so did the
  // checks between, as the compiled pattern is kept for one cache at a time.
  it('explain() reads the matches and path caches of its engine', async () => {
    const policy: AccessControl.IPolicy<Action, ResourceType, RoleId> = {
      algorithm: 'deny-overrides',
      id: 'p',
      name: 'P',
      rules: [
        {
          actions: ['read'],
          conditions: { all: [{ field: 'resource.attributes.slug', operator: 'matches', value: '^draft-' }] },
          effect: 'deny',
          id: 'r',
          priority: 0,
          resources: ['post'],
        },
      ],
    }
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      assignments: { 'user-1': ['viewer'] as RoleId[] },
      policies: [policy],
      roles: [viewerRole],
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope, 'development'>({ adapter, mode: 'development' })
    const caches = (
      engine as unknown as { _caches: { regex: Map<string, RegExp>; path: Map<string, string[] | null> } }
    )._caches
    const explained = await engine.explain('user-1', 'read', { attributes: { slug: 'draft-1' }, type: 'post' })
    expect(explained.decision.allowed).toBe(false)
    expect(caches.regex.size).toBeGreaterThan(0)
    expect(caches.path.size).toBeGreaterThan(0)
  })

  it('module-level iamFlushSharedCaches drops process-wide regex + path caches', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60 })
    expect(typeof iamFlushSharedCaches).toBe('function')
    iamFlushSharedCaches()
    // Subsequent eval still works after flush (lazy re-populate).
    expect(await engine.can('user-1', 'read', { type: 'post', attributes: {} })).toBe(true)
  })

  it('_loadAllPolicies mid-flight: invalidatePolicies does not repopulate merged cache', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    // Only the interpreter reads the merged list. Under 'first-applicable' no table is built, so the merged load is
    // the one that waits for the policies.
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope, 'development'>({
      adapter,
      cacheTTL: 60,
      mode: 'development',
      policyCombine: 'first-applicable',
    })
    // Warm the subject cache so the batch's pre-loop `Promise.all` is waiting
    // on the merged load alone.
    await engine.permissions('user-1', [{ action: 'read', resource: 'post' }])
    engine.cache.invalidatePolicies()

    const origPolicies = adapter.listPolicies.bind(adapter)
    adapter.listPolicies = async () => {
      await new Promise((r) => setTimeout(r, 5))
      return origPolicies()
    }

    // NOTE: `permissions()` with no checks, not `can()`: it awaits the merged load once and reloads nothing after,
    // so an empty cache is the honest assertion.
    const internals = engine as unknown as { _inFlight: { merged: { value: Promise<unknown> | null } } }
    const pending = engine.permissions('user-1', [])
    // Poll on a macrotask, because the stub waits on a `setTimeout` that a
    // microtask-only spin would starve.
    while (internals._inFlight.merged.value === null) await new Promise((r) => setTimeout(r, 0))
    engine.cache.invalidatePolicies()
    await pending

    // `runSingleFlight` writes back only if the slot still holds its own promise, so the mid-flight
    // invalidation wins and the stale value is never cached.
    const cache = (engine as unknown as { _mergedPolicyCache: { get(k: string): unknown } })._mergedPolicyCache
    expect(cache.get('merged')).toBeUndefined()
  })

  it('rbac cached policy is frozen - consumer mutation throws in strict mode', async () => {
    // Cached Policy is a shared reference; mutations would corrupt subsequent
    // loadAllPolicies() callers. Strict-mode JS throws on frozen-target writes.
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope, 'development'>({
      adapter,
      cacheTTL: 60,
      mode: 'development',
    })
    await engine.explain('user-1', 'read', { type: 'post', attributes: {} })
    // Reach into private cache via a typed accessor on the engine for the test only.
    const cache = (engine as unknown as { _rbacPolicyCache: { get(k: string): { rules: unknown[] } | undefined } })
      ._rbacPolicyCache
    const cached = cache.get('rbac')!
    expect(Object.isFrozen(cached)).toBe(true)
    expect(Object.isFrozen(cached.rules)).toBe(true)
    // strict mode is enabled in vitest by default; push on frozen array throws.
    expect(() => (cached.rules as unknown[]).push({})).toThrow()
  })

  it('invalidate() during a pending load: result is consistent with the post-invalidate adapter state', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { 'user-1': ['viewer'] as RoleId[] },
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60 })

    // Slow listPolicies so we can interleave invalidate().
    const origPolicies = adapter.listPolicies.bind(adapter)
    adapter.listPolicies = async () => {
      await new Promise((r) => setTimeout(r, 5))
      return origPolicies()
    }

    const pending = engine.can('user-1', 'read', { type: 'post', attributes: {} })
    engine.cache.invalidate() // mid-flight
    await expect(pending).resolves.toBe(true)
    // Post-race: engine remains functional and reflects the live adapter state.
    await adapter.savePolicy({
      id: 'extra',
      name: 'Extra',
      algorithm: 'deny-overrides',
      rules: [
        { id: 'r-deny', effect: 'deny', priority: 10, actions: ['read'], resources: ['post'], conditions: { all: [] } },
      ],
    })
    engine.cache.invalidatePolicies()
    expect(await engine.can('user-1', 'read', { type: 'post', attributes: {} })).toBe(false)
  })

  it('invalidateRoles(roleId) evicts subjects that inherit the role transitively', async () => {
    // user-admin holds 'admin' which inherits 'editor' which inherits 'viewer'.
    // IamRequest.ISubject.roles is the resolved set, so mutating 'viewer' must still evict.
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole, editorRole, adminRole],
      assignments: { 'user-admin': ['admin'] as RoleId[] },
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60 })

    expect(await engine.can('user-admin', 'read', { type: 'post', attributes: {} })).toBe(true)

    let calls = 0
    const orig = adapter.getSubjectRoles.bind(adapter)
    adapter.getSubjectRoles = async (id) => {
      calls++
      return orig(id)
    }

    engine.cache.invalidateRoles('viewer' as RoleId)
    await engine.can('user-admin', 'read', { type: 'post', attributes: {} })
    expect(calls).toBe(1)
  })

  it.each([
    ['explain()', 'explain'],
    ['a check', 'can'],
  ] as const)('synthesised RBAC policy is deep-frozen (M2): the one %s reads', async (_name, ask) => {
    // A live TTL: with the suite's `cacheTTL: 0` the entry expires as it is written and the read races it.
    // Freezing happens on write, so the TTL does not affect what is asserted.
    const engine = createEngine({ cacheTTL: 60_000 })
    await engine[ask]('user-editor', 'read', { type: 'post', attributes: {} })
    const internal = engine as unknown as {
      _compiledTable: { policies: AccessControl.IPolicy[] } | null
      _rbacPolicyCache: { get(k: string): AccessControl.IPolicy | undefined }
    }
    const rbac = ask === 'can' ? internal._compiledTable?.policies[0] : internal._rbacPolicyCache.get('rbac')
    expect(rbac?.id).toBe('__rbac__')
    expect(Object.isFrozen(rbac)).toBe(true)
    expect(Object.isFrozen(rbac?.rules)).toBe(true)
    expect(rbac?.rules.length).toBeGreaterThan(1)
    for (const rule of rbac!.rules) {
      expect(Object.isFrozen(rule)).toBe(true)
      expect(Object.isFrozen(rule.actions)).toBe(true)
      expect(Object.isFrozen(rule.resources)).toBe(true)
      expect(Object.isFrozen(rule.conditions)).toBe(true)
    }
  })

  it('RBAC rebuild is single-flighted across concurrent cold callers (M3)', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole, editorRole, adminRole],
      assignments: { 'user-admin': ['admin'] as RoleId[] },
    })
    let listRoleCalls = 0
    const origListRoles = adapter.listRoles.bind(adapter)
    adapter.listRoles = async () => {
      listRoleCalls++
      return origListRoles()
    }
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60 })

    await Promise.all([
      engine.can('user-admin', 'read', { type: 'post', attributes: {} }),
      engine.can('user-admin', 'read', { type: 'post', attributes: {} }),
      engine.can('user-admin', 'read', { type: 'post', attributes: {} }),
    ])
    expect(listRoleCalls).toBe(1)
  })
})

describe('Engine - adapter timeout (B1)', () => {
  it('aborts a hung listPolicies after adapterTimeoutMs', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ roles: [viewerRole] })
    // IamAdapter ignores the signal and never resolves; the engine's timer must
    // fire and reject with the timeout error.
    adapter.listPolicies = () => new Promise(() => {})
    const errors: Error[] = []
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter,
      cacheTTL: 0,
      adapterTimeoutMs: 30,
      hooks: {
        onError: (e) => {
          errors.push(e)
        },
      },
    })
    expect(await engine.can('user-1', 'read', { type: 'post', attributes: {} })).toBe(false)
    expect(errors[0]?.message).toMatch(/timed out/)
  })

  it('hard-cancels the underlying adapter call via AbortSignal', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ roles: [viewerRole] })
    let aborted = false
    adapter.listPolicies = (opts) =>
      new Promise((_resolve, reject) => {
        opts?.signal?.addEventListener('abort', () => {
          aborted = true
          reject(new Error('aborted'))
        })
      })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter,
      cacheTTL: 0,
      adapterTimeoutMs: 30,
    })
    await engine.can('user-1', 'read', { type: 'post', attributes: {} })
    expect(aborted).toBe(true)
  })
})

describe('Engine - cross-instance invalidator (B2)', () => {
  function makeBus<TRole extends string = string>(): {
    invalidatorFor(): {
      publish(event: { kind: string; roleId?: TRole; subjectId?: string }): void
      subscribe(h: (event: { kind: string; roleId?: TRole; subjectId?: string }) => void): () => void
    }
  } {
    const handlers = new Set<(event: never) => void>()
    return {
      invalidatorFor() {
        return {
          publish(event) {
            for (const h of handlers) (h as (e: typeof event) => void)(event)
          },
          subscribe(h) {
            handlers.add(h as (e: never) => void)
            return () => {
              handlers.delete(h as (e: never) => void)
            }
          },
        }
      },
    }
  }

  it('broadcasts invalidate events across engine instances and applies them locally', async () => {
    const bus = makeBus<RoleId>()
    const adapterA = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { u1: ['viewer'] as RoleId[] },
    })
    const adapterB = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { u1: ['viewer'] as RoleId[] },
    })
    const engineA = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter: adapterA,
      cacheTTL: 60,
      invalidator: bus.invalidatorFor() as never,
    })
    const engineB = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter: adapterB,
      cacheTTL: 60,
      invalidator: bus.invalidatorFor() as never,
    })

    // Warm B's cache.
    await engineB.can('u1', 'read', { type: 'post', attributes: {} })
    let listCallsB = 0
    const orig = adapterB.listPolicies.bind(adapterB)
    adapterB.listPolicies = (opts) => {
      listCallsB++
      return orig(opts)
    }

    // A invalidates locally -> publishes -> B drops its caches.
    engineA.cache.invalidatePolicies()

    await engineB.can('u1', 'read', { type: 'post', attributes: {} })
    expect(listCallsB).toBe(1)

    engineA.dispose()
    engineB.dispose()
  })

  it('does not echo self-published events back into the same engine', async () => {
    const bus = makeBus<RoleId>()
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ roles: [viewerRole] })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({
      adapter,
      cacheTTL: 60,
      invalidator: bus.invalidatorFor() as never,
    })
    let listCalls = 0
    const orig = adapter.listPolicies.bind(adapter)
    adapter.listPolicies = (opts) => {
      listCalls++
      return orig(opts)
    }
    await engine.can('u', 'read', { type: 'post', attributes: {} })
    engine.cache.invalidatePolicies()
    await engine.can('u', 'read', { type: 'post', attributes: {} })
    // The publish echoes back through our own subscription with `broadcast: false`, so warm call +
    // invalidate + cold call is exactly 2 listPolicies calls.
    expect(listCalls).toBe(2)
    engine.dispose()
  })
})

describe('Engine.healthCheck() (N2)', () => {
  it('returns ok=true when the adapter responds', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ roles: [viewerRole] })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })
    const health = await engine.healthCheck()
    expect(health.ok).toBe(true)
    expect(health.adapter).toBe('ok')
    expect(health.adapterLatencyMs).toBeGreaterThanOrEqual(0)
    expect(health.lastError).toBeUndefined()
  })

  it('returns ok=false and the error when the adapter throws', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({})
    adapter.listPolicies = async () => {
      throw new Error('db dead')
    }
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })
    const health = await engine.healthCheck()
    expect(health.ok).toBe(false)
    expect(health.adapter).toBe('fail')
    expect(health.lastError).toBe('db dead')
  })

  it('asks the store each time, however much is cached', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ roles: [viewerRole] })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60 })
    expect((await engine.healthCheck()).ok).toBe(true)
    adapter.listPolicies = async () => {
      throw new Error('db dead')
    }
    expect(await engine.healthCheck()).toMatchObject({ adapter: 'fail', lastError: 'db dead', ok: false })
  })

  it('says which call did not answer in time', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ roles: [viewerRole] })
    adapter.listPolicies = () => new Promise(() => {})
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, adapterTimeoutMs: 30 })
    expect((await engine.healthCheck()).lastError).toBe(
      '[@gentleduck/iam:engine] healthCheck.listPolicies timed out after 30ms',
    )
  })

  it('reports cache hit rate after warmup', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      roles: [viewerRole],
      assignments: { u1: ['viewer'] as RoleId[] },
    })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60 })
    await engine.can('u1', 'read', { type: 'post', attributes: {} })
    await engine.can('u1', 'read', { type: 'post', attributes: {} })
    const h = await engine.healthCheck()
    expect(h.cacheHitRate).toBeGreaterThan(0)
  })
})

describe('Engine.preload() (N4)', () => {
  it('warms merged-policy cache so the first can() is hot', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ roles: [viewerRole] })
    let listCalls = 0
    const orig = adapter.listPolicies.bind(adapter)
    adapter.listPolicies = (opts) => {
      listCalls++
      return orig(opts)
    }
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60 })
    await engine.preload()
    await engine.can('u', 'read', { type: 'post', attributes: {} })
    expect(listCalls).toBe(1)
  })

  it('preload({ validator: true }) eagerly loads the lazy validator chunk', async () => {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ roles: [viewerRole] })
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 60 })
    // Must not throw. Validator chunk loads + memoised; first admin write
    // afterwards skips the dynamic import wait.
    await engine.preload({ validator: true })
    await engine.admin.savePolicy({
      id: 'p1',
      name: 'p',
      algorithm: 'deny-overrides',
      rules: [],
    } as never)
  })
})

// PERF: past 16,383 characters Node files every key of a `permissions()` map in one hash bucket, so one batch of checks
// with a long scope cost seconds of CPU. A check's text is held to 1,024 characters, as a request's scope and id are.
describe('permissions() refuses a check whose text is too long', () => {
  const adapter = new IamMemoryAdapter({
    assignments: { u1: ['viewer'] },
    roles: [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }],
  })
  const long = 'x'.repeat(1025)
  it.each([
    ['action', { action: long, resource: 'post' }],
    ['resource', { action: 'read', resource: long }],
    ['resourceId', { action: 'read', resource: 'post', resourceId: long }],
    ['scope', { action: 'read', resource: 'post', scope: long }],
  ] as const)('%s', async (field, check) => {
    const engine = new IamEngine<string, string, string, string>({ adapter })
    const refused = await engine.permissions('u1', [{ action: 'read', resource: 'post' }, check]).catch((e) => e)
    expect(hasIamErrorCode(refused, 'IAM_VALIDATION_FAILED')).toBe(true)
    expect(JSON.stringify(metaOf(refused as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED'))).toContain(
      `checks[1].${field}`,
    )
  })

  it('takes 1,024 characters', async () => {
    const engine = new IamEngine<string, string, string, string>({ adapter })
    const at = 'x'.repeat(1024)
    const map = await engine.permissions('u1', [{ action: 'read', resource: 'post', resourceId: at, scope: at }])
    expect(Object.values(map)).toEqual([true])
  })

  it('reads each check once, so a getter cannot hand the key a longer text than was checked', async () => {
    const engine = new IamEngine<string, string, string, string>({ adapter })
    let reads = 0
    const check = {
      action: 'read',
      resource: 'post',
      get scope() {
        reads++
        return reads === 1 ? 'org-1' : long
      },
    }
    const map = await engine.permissions('u1', [check]).catch((e) => e)
    expect(reads).toBe(1)
    expect(Object.keys(map)).toEqual(['@org-1:read:post'])
  })
})
