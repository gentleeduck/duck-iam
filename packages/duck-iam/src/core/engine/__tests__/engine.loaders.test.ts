import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { IamLRUCache } from '../../../shared/cache'
import { hasIamErrorCode, type IamError, metaOf } from '../../errors'
import type { AccessControl, IamAdapter, IamRequest } from '../../types'
import {
  type IIamLoaderDeps,
  loadAllPolicies,
  loadPolicies,
  loadRbacPolicy,
  loadRoles,
  resolveSubject,
} from '../engine.loaders'

type A = string
type R = string
type Ro = string
type S = string

function makeAdapter(overrides: Partial<IamAdapter.IAdapter<A, R, Ro, S>> = {}): IamAdapter.IAdapter<A, R, Ro, S> {
  return {
    listPolicies: async () => [],
    getPolicy: async () => null,
    savePolicy: async () => {},
    deletePolicy: async () => {},
    listRoles: async () => [],
    getRole: async () => null,
    saveRole: async () => {},
    deleteRole: async () => {},
    getSubjectRoles: async () => [],
    getSubjectAttributes: async () => ({}),
    assignRole: async () => {},
    revokeRole: async () => {},
    setSubjectAttributes: async () => {},
    ...overrides,
  }
}

function makeDeps(overrides: Partial<IIamLoaderDeps<A, R, Ro, S>> = {}): IIamLoaderDeps<A, R, Ro, S> {
  return {
    adapter: makeAdapter(),
    policyCache: new IamLRUCache<AccessControl.IPolicy[]>(100, 60_000),
    roleCache: new IamLRUCache<AccessControl.IRole[]>(100, 60_000),
    rbacPolicyCache: new IamLRUCache<AccessControl.IPolicy>(100, 60_000),
    mergedPolicyCache: new IamLRUCache<AccessControl.IPolicy[]>(100, 60_000),
    subjectCache: new IamLRUCache<IamRequest.ISubject>(100, 60_000),
    reportUndefinedAssignedRole: () => {},
    refuseBrokenRows: async () => {},
    refuseUnusableRows: async () => {},
    reportPolicyTargetProblems: () => {},
    scopeCombine: 'union',
    scopeMode: 'flat',
    inFlight: {
      policies: { value: null },
      roles: { value: null },
      merged: { value: null },
      subjects: new Map(),
    },
    maxPolicies: 1000,
    maxRoles: 1000,
    maxConcurrentSubjectLoads: 0,
    subjectLoads: new Set(),
    withTimeout: (fn) => fn({ signal: new AbortController().signal }),
    ...overrides,
  }
}

/** A promise plus its externally-callable resolver, for controlling adapter-call timing in tests. */
function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolve!: (value: T) => void
  const promise = new Promise<T>((r) => {
    resolve = r
  })
  return { promise, resolve }
}

/** The details of the cap error `load` rejects with. */
async function capExceeded(load: Promise<unknown>): Promise<unknown> {
  const err = await load.then(
    () => undefined,
    (e: unknown) => e,
  )
  expect(hasIamErrorCode(err, 'IAM_ENGINE_ROW_CAP_EXCEEDED')).toBe(true)
  return metaOf(err as IamError<'IAM_ENGINE_ROW_CAP_EXCEEDED'>, 'IAM_ENGINE_ROW_CAP_EXCEEDED')
}

describe('loadPolicies', () => {
  let deps: IIamLoaderDeps<A, R, Ro, S>
  beforeEach(() => {
    deps = makeDeps()
  })

  it('caches the policy list under "all"', async () => {
    const policies: AccessControl.IPolicy[] = [{ id: 'p', name: 'p', algorithm: 'deny-overrides' as const, rules: [] }]
    deps.adapter.listPolicies = vi.fn(async () => policies)
    await loadPolicies(deps)
    expect(deps.policyCache.get('all')).toEqual(policies)
    expect(deps.adapter.listPolicies).toHaveBeenCalledTimes(1)
  })

  it('returns the cached value without calling the adapter on the second call', async () => {
    const adapter = vi.fn(async () => [])
    deps.adapter.listPolicies = adapter
    await loadPolicies(deps)
    await loadPolicies(deps)
    expect(adapter).toHaveBeenCalledTimes(1)
  })

  it('single-flights concurrent callers (one adapter call, both get the same value)', async () => {
    let resolveAdapter!: (v: AccessControl.IPolicy[]) => void
    const adapterPromise = new Promise<AccessControl.IPolicy[]>((r) => {
      resolveAdapter = r
    })
    deps.adapter.listPolicies = vi.fn(() => adapterPromise)
    const p1 = loadPolicies(deps)
    const p2 = loadPolicies(deps)
    expect(deps.adapter.listPolicies).toHaveBeenCalledTimes(1)
    resolveAdapter([{ id: 'x', name: 'x', algorithm: 'deny-overrides' as const, rules: [] }])
    const [a, b] = await Promise.all([p1, p2])
    expect(a).toBe(b)
  })

  it('loads maxPolicies policies and throws for one more', async () => {
    deps.maxPolicies = 2
    const stored = ['a', 'b'].map((id) => ({ id, name: id, algorithm: 'deny-overrides' as const, rules: [] }))
    deps.adapter.listPolicies = async () => stored
    await expect(loadPolicies(deps)).resolves.toHaveLength(2)

    deps.policyCache.clear()
    stored.push({ id: 'c', name: 'c', algorithm: 'deny-overrides', rules: [] })
    expect(await capExceeded(loadPolicies(deps))).toEqual({
      cap: 2,
      capField: 'maxPolicies',
      count: 3,
      noun: 'policies',
    })
    expect(deps.policyCache.get('all')).toBeUndefined()
  })

  it('mid-flight cache clear is honored: produce resolves but cache stays empty', async () => {
    let resolveAdapter!: (v: AccessControl.IPolicy[]) => void
    const adapterPromise = new Promise<AccessControl.IPolicy[]>((r) => {
      resolveAdapter = r
    })
    deps.adapter.listPolicies = () => adapterPromise
    const pending = loadPolicies(deps)
    await Promise.resolve()
    // Mid-flight: clear the in-flight slot (mimics an invalidate).
    deps.inFlight.policies.value = null
    deps.policyCache.clear()
    resolveAdapter([{ id: 'p', name: 'p', algorithm: 'deny-overrides' as const, rules: [] }])
    await pending
    expect(deps.policyCache.get('all')).toBeUndefined()
  })
})

describe('loadRoles', () => {
  it('caches roles under "all"', async () => {
    const roles: AccessControl.IRole[] = [{ id: 'admin', name: 'admin', permissions: [] }]
    const deps = makeDeps()
    deps.adapter.listRoles = async () => roles
    await loadRoles(deps)
    expect(deps.roleCache.get('all')).toEqual(roles)
  })

  it('loads maxRoles roles and throws for one more', async () => {
    const deps = makeDeps({ maxRoles: 2 })
    const stored = ['a', 'b'].map((id) => ({ id, name: id, permissions: [] }))
    deps.adapter.listRoles = async () => stored
    await expect(loadRoles(deps)).resolves.toHaveLength(2)

    deps.roleCache.clear()
    stored.push({ id: 'c', name: 'c', permissions: [] })
    expect(await capExceeded(loadRoles(deps))).toEqual({ cap: 2, capField: 'maxRoles', count: 3, noun: 'roles' })
    expect(deps.roleCache.get('all')).toBeUndefined()
  })
})

describe('loadRbacPolicy', () => {
  it('builds + caches a deep-frozen RBAC policy from roles', async () => {
    const deps = makeDeps()
    deps.adapter.listRoles = async () => [
      { id: 'viewer', name: 'viewer', permissions: [{ action: 'read', resource: 'post' }] },
    ]
    const policy = loadRbacPolicy(deps, await loadRoles(deps))
    expect(Object.isFrozen(policy)).toBe(true)
    expect(deps.rbacPolicyCache.get('rbac')).toBe(policy)
  })

  it('returns the cached policy on the second call', async () => {
    const deps = makeDeps()
    const first = loadRbacPolicy(deps, await loadRoles(deps))
    expect(loadRbacPolicy(deps, await loadRoles(deps))).toBe(first)
  })

  it('keeps nothing of a list that is no longer the cached one', async () => {
    const deps = makeDeps()
    const readPost = { id: 'viewer', name: 'viewer', permissions: [{ action: 'read', resource: 'post' }] }
    deps.adapter.listRoles = async () => [readPost]
    const before = await loadRoles(deps)
    deps.roleCache.clear()
    deps.adapter.listRoles = async () => [{ ...readPost, permissions: [] }]

    expect(loadRbacPolicy(deps, before).rules).toHaveLength(1)
    expect(deps.rbacPolicyCache.size).toBe(0)
    const after = await loadRoles(deps)
    expect(loadRbacPolicy(deps, after).rules).toHaveLength(0)
    // Asked again for the old list, it does not answer with the policy of the new one.
    expect(loadRbacPolicy(deps, before).rules).toHaveLength(1)
    expect(loadRbacPolicy(deps, after).rules).toHaveLength(0)
  })

  // A custom adapter may answer with the rows it keeps and edit them in place later. The freeze is the engine's, so it
  // lands on a copy; frozen, the adapter's own edit threw in strict code and was dropped in sloppy code.
  it("freezes a copy of a permission's conditions, never the adapter's own", async () => {
    class Leaf {
      get field(): string {
        return 'resource.attributes.ownerId'
      }
      readonly operator = 'eq'
      readonly value = '$subject.id'
    }
    const leaf = { field: 'resource.attributes.status', operator: 'in', value: ['draft'] }
    const classLeaf = new Leaf()
    const conditions = { all: [leaf, classLeaf] } as unknown as AccessControl.IConditionGroup
    const deps = makeDeps()
    deps.adapter.listRoles = async () => [
      { id: 'editor', name: 'editor', permissions: [{ action: 'delete', resource: 'post', conditions }] },
    ]
    const policy = loadRbacPolicy(deps, await loadRoles(deps))
    for (const own of [conditions, conditions.all, leaf, leaf.value, classLeaf])
      expect(Object.isFrozen(own)).toBe(false)
    const [, copy] = (policy.rules[0]?.conditions as { all: AccessControl.IConditionGroup[] }).all
    expect(Object.isFrozen(copy)).toBe(true)
    // The copy still reads what the evaluator reads, the getters of a class included.
    expect(copy).toEqual({
      all: [
        { field: 'resource.attributes.status', operator: 'in', value: ['draft'] },
        { field: 'resource.attributes.ownerId', operator: 'eq', value: '$subject.id' },
      ],
    })
  })
})

describe('loadAllPolicies', () => {
  it('merges user policies with the synthesised RBAC policy when RBAC has rules', async () => {
    const deps = makeDeps()
    deps.adapter.listPolicies = async () => [
      { id: 'user', name: 'user', algorithm: 'deny-overrides' as const, rules: [] },
    ]
    deps.adapter.listRoles = async () => [
      { id: 'viewer', name: 'viewer', permissions: [{ action: 'read', resource: 'post' }] },
    ]
    const merged = await loadAllPolicies(deps)
    expect(merged.length).toBe(2)
    expect(merged[0]?.id).not.toBe('user') // rbac prefixed
  })

  it('omits the RBAC policy when it has no rules (avoids default-deny under AND combine)', async () => {
    const deps = makeDeps()
    deps.adapter.listPolicies = async () => [
      { id: 'user', name: 'user', algorithm: 'deny-overrides' as const, rules: [] },
    ]
    deps.adapter.listRoles = async () => []
    const merged = await loadAllPolicies(deps)
    expect(merged.length).toBe(1)
    expect(merged[0]?.id).toBe('user')
  })

  it('caches the merged result under "merged"', async () => {
    const deps = makeDeps()
    await loadAllPolicies(deps)
    expect(deps.mergedPolicyCache.get('merged')).toBeDefined()
  })
})

describe('what is built from cached rows expires with them, not a full lifetime later', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('the policy made from the roles, with the roles', async () => {
    const deps = makeDeps()
    const roles = await loadRoles(deps)
    const readAt = Date.now()
    vi.advanceTimersByTime(10_000)
    loadRbacPolicy(deps, roles)
    expect(deps.rbacPolicyCache.expiresAt('rbac')).toBe(readAt + 60_000)
  })

  it.each([
    ['policies', loadPolicies],
    ['roles', loadRoles],
  ] as const)('the merged policies, with the older of the two: here the %s', async (_name, loadFirst) => {
    const deps = makeDeps()
    await loadFirst(deps)
    const readAt = Date.now()
    vi.advanceTimersByTime(10_000)
    await loadAllPolicies(deps)
    expect(deps.mergedPolicyCache.expiresAt('merged')).toBe(readAt + 60_000)
  })
})

it('every adapter call has a name, so that a timeout says which one did not answer', async () => {
  const names: string[] = []
  const deps = makeDeps({
    withTimeout: (fn, label) => {
      names.push(label)
      return fn({ signal: new AbortController().signal })
    },
  })
  deps.adapter.getSubjectScopedRoles = async () => []
  deps.adapter.getSubjectGrantBoundary = async () => null
  await loadAllPolicies(deps)
  await resolveSubject(deps, 's-1')
  expect(names.sort()).toEqual([
    'getSubjectAttributes',
    'getSubjectGrantBoundary',
    'getSubjectRoles',
    'getSubjectScopedRoles',
    'listPolicies',
    'listRoles',
  ])
})

describe('resolveSubject', () => {
  it('reads the role list once, however many subjects load', async () => {
    let idsRead = 0
    const role = (id: string, inherits: string[]): AccessControl.IRole => ({
      get id() {
        idsRead++
        return id
      },
      inherits,
      name: id,
      permissions: [],
    })
    const deps = makeDeps()
    deps.adapter.listRoles = async () => [role('admin', ['editor']), role('editor', []), role('viewer', [])]
    deps.adapter.getSubjectRoles = async () => ['admin']
    deps.adapter.getSubjectScopedRoles = async () => [{ role: 'viewer', scope: 'org-1' }]
    await resolveSubject(deps, 's-1')
    const afterOne = idsRead
    const second = await resolveSubject(deps, 's-2')
    expect(second.roles).toEqual(['admin', 'editor'])
    expect(second.scopedRoles).toEqual([{ role: 'viewer', scope: 'org-1' }])
    expect(idsRead).toBe(afterOne)
  })

  it('sees an array the adapter edits in place once the role cache is dropped', async () => {
    const roles: AccessControl.IRole[] = [{ id: 'admin', name: 'admin', permissions: [] }]
    const deps = makeDeps()
    deps.adapter.listRoles = async () => roles
    deps.adapter.getSubjectRoles = async () => ['admin']
    expect((await resolveSubject(deps, 's-1')).roles).toEqual(['admin'])

    roles[0] = { id: 'admin', inherits: ['editor'], name: 'admin', permissions: [] }
    roles.push({ id: 'editor', name: 'editor', permissions: [] })
    deps.roleCache.clear()
    expect((await resolveSubject(deps, 's-2')).roles).toEqual(['admin', 'editor'])
  })

  it('builds a IamRequest.ISubject from adapter calls', async () => {
    const deps = makeDeps()
    deps.adapter.getSubjectRoles = async () => ['admin']
    deps.adapter.getSubjectAttributes = async () => ({ dept: 'eng' })
    deps.adapter.listRoles = async () => [{ id: 'admin', name: 'admin', permissions: [] }]
    const subject = await resolveSubject(deps, 's-1')
    expect(subject.id).toBe('s-1')
    expect(subject.roles).toContain('admin')
    expect(subject.attributes.dept).toBe('eng')
  })

  it('caches per-subjectId', async () => {
    const deps = makeDeps()
    const getRoles = vi.fn(async () => [])
    deps.adapter.getSubjectRoles = getRoles
    await resolveSubject(deps, 's-1')
    await resolveSubject(deps, 's-1')
    expect(getRoles).toHaveBeenCalledTimes(1)
  })

  it('different subjectIds bypass each other in the cache', async () => {
    const deps = makeDeps()
    const getRoles = vi.fn(async () => [])
    deps.adapter.getSubjectRoles = getRoles
    await resolveSubject(deps, 's-1')
    await resolveSubject(deps, 's-2')
    expect(getRoles).toHaveBeenCalledTimes(2)
  })

  it('reads scoped roles when adapter supports them', async () => {
    const deps = makeDeps()
    deps.adapter.getSubjectScopedRoles = async () => [{ scope: 'org-1', role: 'admin' }]
    const subject = await resolveSubject(deps, 's-1')
    expect(subject.scopedRoles).toEqual([{ scope: 'org-1', role: 'admin' }])
  })

  it('tags a role reached through cross-scope inheritance with its OWN scope, not the source assignment scope', async () => {
    const deps = makeDeps()
    deps.adapter.listRoles = async () => [
      {
        id: 'company:superadmin',
        name: 'company superadmin',
        permissions: [],
        scope: 'company',
        inherits: ['marketplace:owner'],
      },
      { id: 'marketplace:owner', name: 'marketplace owner', permissions: [], scope: 'marketplace' },
    ]
    deps.adapter.getSubjectScopedRoles = async () => [{ role: 'company:superadmin', scope: 'company' }]
    const subject = await resolveSubject(deps, 's-1')
    expect(subject.scopedRoles).toContainEqual({ role: 'company:superadmin', scope: 'company' })
    expect(subject.scopedRoles).toContainEqual({ role: 'marketplace:owner', scope: 'marketplace' })
  })

  it('falls back to the assignment row scope for an inherited role with no scope of its own', async () => {
    const deps = makeDeps()
    deps.adapter.listRoles = async () => [
      { id: 'org:admin', name: 'org admin', permissions: [], scope: 'org-1', inherits: ['legacy:base'] },
      // No `scope` field: a generic role with no declared home scope.
      { id: 'legacy:base', name: 'legacy base', permissions: [] },
    ]
    deps.adapter.getSubjectScopedRoles = async () => [{ role: 'org:admin', scope: 'org-1' }]
    const subject = await resolveSubject(deps, 's-1')
    expect(subject.scopedRoles).toContainEqual({ role: 'org:admin', scope: 'org-1' })
    expect(subject.scopedRoles).toContainEqual({ role: 'legacy:base', scope: 'org-1' })
  })

  it('preserves the assignment row scope for the directly assigned role, even when that role declares a different default scope', async () => {
    const deps = makeDeps()
    deps.adapter.listRoles = async () => [
      // Declares 'marketplace' as its default but is assigned at a concrete scope ('store-42').
      { id: 'store:manager', name: 'store manager', permissions: [], scope: 'marketplace' },
    ]
    deps.adapter.getSubjectScopedRoles = async () => [{ role: 'store:manager', scope: 'store-42' }]
    const subject = await resolveSubject(deps, 's-1')
    expect(subject.scopedRoles).toContainEqual({ role: 'store:manager', scope: 'store-42' })
  })
})

describe('resolveSubject: maxConcurrentSubjectLoads cap', () => {
  it('rejects a new subject load once the cap of in-flight loads is reached, without calling the adapter', async () => {
    const deps = makeDeps({ maxConcurrentSubjectLoads: 2 })
    const gate1 = deferred<string[]>()
    const gate2 = deferred<string[]>()
    const getRoles = vi.fn().mockReturnValueOnce(gate1.promise).mockReturnValueOnce(gate2.promise)
    deps.adapter.getSubjectRoles = getRoles

    // Two loads in flight, neither settled yet - fills the cap.
    const p1 = resolveSubject(deps, 's-1')
    const p2 = resolveSubject(deps, 's-2')

    const err = await resolveSubject(deps, 's-3').then(
      () => {
        throw new Error('expected resolveSubject() to throw')
      },
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_ENGINE_SUBJECT_LOAD_SHED')).toBe(true)
    expect(metaOf(err as IamError<'IAM_ENGINE_SUBJECT_LOAD_SHED'>, 'IAM_ENGINE_SUBJECT_LOAD_SHED')).toEqual({
      cap: 2,
      inFlight: 2,
      subjectId: 's-3',
    })
    expect(getRoles).toHaveBeenCalledTimes(2) // s-3 never reached the adapter

    gate1.resolve([])
    gate2.resolve([])
    await Promise.all([p1, p2])
  })

  it('does not count a call for an already in-flight key against the cap', async () => {
    const deps = makeDeps({ maxConcurrentSubjectLoads: 1 })
    const gate = deferred<string[]>()
    deps.adapter.getSubjectRoles = vi.fn(() => gate.promise)

    const p1 = resolveSubject(deps, 's-1')
    const p2 = resolveSubject(deps, 's-1') // same key, shares the single-flight slot

    gate.resolve(['admin'])
    const [s1, s2] = await Promise.all([p1, p2])
    expect(s1).toEqual(s2)
  })

  it('does not gate a subject already served from cache', async () => {
    const deps = makeDeps({ maxConcurrentSubjectLoads: 1 })
    await resolveSubject(deps, 's-1') // populates the cache, settles immediately
    // Cap is full only while a load is in flight; nothing is in flight here.
    await expect(resolveSubject(deps, 's-1')).resolves.toBeDefined()
  })

  it('0 (default) leaves subject loading unbounded', async () => {
    const deps = makeDeps({ maxConcurrentSubjectLoads: 0 })
    const gates = [deferred<string[]>(), deferred<string[]>(), deferred<string[]>()]
    let call = 0
    deps.adapter.getSubjectRoles = vi.fn(() => gates[call++]!.promise)

    const loads = [resolveSubject(deps, 's-1'), resolveSubject(deps, 's-2'), resolveSubject(deps, 's-3')]
    for (const g of gates) g.resolve([])
    await expect(Promise.all(loads)).resolves.toHaveLength(3)
  })
})

// PERF: the roles below each role, and the scopes their permissions are gated at, depend on the role list alone. Walked
// per grant, a subject with many grants of a large layered catalog took seconds to load.
describe('the place walk of scoped grants', () => {
  it('reads each role once per role list, however many grants hold it', async () => {
    const { IamMemoryAdapter } = await import('../../../adapters/memory')
    const { IamEngine } = await import('../engine')
    const LAYERS = 4
    const WIDTH = 4
    const id = (layer: number, at: number) => `r${layer}-${at}`
    let reads = 0
    const roles: AccessControl.IRole[] = []
    for (let layer = 0; layer < LAYERS; layer++) {
      for (let at = 0; at < WIDTH; at++) {
        const permissions = layer === LAYERS - 1 ? [{ action: 'read', resource: 'doc', scope: `p-${at}` }] : []
        const role = {
          id: id(layer, at),
          name: id(layer, at),
          scope: `org-${layer}-${at}`,
          ...(layer < LAYERS - 1 && { inherits: Array.from({ length: WIDTH }, (_, k) => id(layer + 1, k)) }),
        } as AccessControl.IRole
        Object.defineProperty(role, 'permissions', {
          enumerable: true,
          get: () => {
            reads++
            return permissions
          },
        })
        roles.push(role)
      }
    }
    const readsFor = async (grants: number): Promise<number> => {
      const list = [...roles]
      const adapter = new IamMemoryAdapter({})
      vi.spyOn(adapter, 'listRoles').mockImplementation(async () => list)
      vi.spyOn(adapter, 'getSubjectScopedRoles').mockImplementation(async () =>
        Array.from({ length: grants }, (_, i) => ({ role: id(0, i % WIDTH), scope: `t-${i}` })),
      )
      const engine = new IamEngine({ adapter })
      reads = 0
      await engine.getEffectiveRoles('alice', 't-1')
      return reads
    }
    const few = await readsFor(WIDTH)
    expect(await readsFor(40 * WIDTH)).toBe(few)
  })
})

// A scoped grant's `attributes` an adapter answers as a Map or a list hold no key a condition reads, so a per-grant
// deny on one stopped applying with no error. They are refused as the subject's own bag is.
describe('a scoped grant whose attributes are no plain bag', () => {
  it.each([
    ['a Map', new Map([['suspended', true]])],
    ['a list', [true]],
    ['text', 'suspended'],
  ])('%s is refused, so its checks deny', async (_name, attributes) => {
    const { IamMemoryAdapter } = await import('../../../adapters/memory')
    const { IamEngine } = await import('../engine')
    const errors: unknown[] = []
    const adapter = new IamMemoryAdapter({
      policies: [
        {
          algorithm: 'deny-overrides',
          id: 'suspended',
          name: 'Suspended',
          rules: [
            {
              actions: ['*'],
              conditions: {
                all: [{ field: 'subject.scopedRoles.0.attributes.suspended', operator: 'eq', value: true }],
              },
              effect: 'deny',
              id: 'no',
              priority: 0,
              resources: ['*'],
            },
          ],
        },
      ],
      roles: [{ id: 'member', name: 'Member', permissions: [{ action: 'read', resource: 'post' }] }],
    })
    vi.spyOn(adapter, 'getSubjectScopedRoles').mockImplementation(async () => [
      { attributes: attributes as never, role: 'member', scope: 'org-1' },
    ])
    const engine = new IamEngine({ adapter, hooks: { onError: (err) => void errors.push(err) } })
    expect(await engine.can('alice', 'read', { attributes: {}, type: 'post' }, undefined, 'org-1')).toBe(false)
    expect(errors.map((err) => hasIamErrorCode(err, 'IAM_VALIDATION_FAILED'))).toEqual([true])
  })
})

// A grant that lost its scope in a custom adapter is a scoped grant: moved into the global read, it held everywhere.
it('says a scoped grant that lost its scope needs it back, not a move to the global read', async () => {
  const subjectProblem = await resolveSubject(
    makeDeps({ adapter: makeAdapter({ getSubjectScopedRoles: async () => [{ role: 'member' } as never] }) }),
    'u1',
  ).catch((err: IamError) => JSON.stringify(metaOf(err, 'IAM_VALIDATION_FAILED')))
  expect(subjectProblem).toContain('a scoped grant needs its scope')
})

// can() closes a loaded subject's scoped grants over `inherits` whether or not the request names a scope. authorize()
// closed the grants of a subject it was handed only when the request named one, so with no scope a condition that reads
// a grant by its place, as `subject.scopedRoles.1.role`, answered one way in can() and another in authorize().
describe('the scoped grants with no scope on the request, in can() and authorize()', () => {
  const ROLES: AccessControl.IRole[] = [
    { id: 'lead', inherits: ['member'], name: 'Lead', permissions: [] },
    { id: 'member', name: 'Member', permissions: [] },
  ]
  /** Allows reading a post, unless the second grant the subject holds is `member`. */
  const POLICY: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'p',
    name: 'p',
    rules: [
      { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'read', priority: 1, resources: ['post'] },
      {
        actions: ['read'],
        conditions: { all: [{ field: 'subject.scopedRoles.1.role', operator: 'eq', value: 'member' }] },
        effect: 'deny',
        id: 'no-inherited-member',
        priority: 10,
        resources: ['post'],
      },
    ],
  }
  const POST = { attributes: {}, type: 'post' }

  it.each(['production', 'development'] as const)('answer alike, %s', async (mode) => {
    const { IamMemoryAdapter } = await import('../../../adapters/memory')
    const { IamEngine } = await import('../engine')
    const adapter = new IamMemoryAdapter({ policies: [POLICY], roles: ROLES })
    await adapter.assignRole('u1', 'lead', 'org-1')
    const engine = new IamEngine({ adapter, mode })
    const given = { attributes: {}, id: 'u1', roles: [], scopedRoles: [{ role: 'lead', scope: 'org-1' }] }

    const viaCan = await engine.can('u1', 'read', POST)
    const viaAuthorize = await engine.authorize({ action: 'read', resource: POST, subject: given })

    expect(viaCan).toBe(false)
    // Production answers a boolean, development the decision.
    expect(typeof viaAuthorize === 'boolean' ? viaAuthorize : viaAuthorize.allowed).toBe(false)
  })
})
