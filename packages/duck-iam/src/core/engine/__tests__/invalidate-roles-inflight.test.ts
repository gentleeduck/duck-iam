import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamLRUCache } from '../../../shared/cache'
import type { AccessControl, IamAdapter, IamRequest } from '../../types'
import { IamEngine } from '../engine'
import { type IEngineCacheBag, invalidateRoles } from '../engine.invalidation'

// An in-flight load has no `subjectCache` entry, so `invalidateRoles(roleId)` and `invalidateSubject(id)` must drop
// in-flight slots too, or a load started before a revoke caches the revoked role for a full TTL.

type Role = 'editor' | 'viewer'

function makeBag(): IEngineCacheBag<Role> {
  return {
    inFlight: {
      merged: { value: null },
      policies: { value: null },
      roles: { value: null },
      subjects: new Map(),
    },
    mergedPolicyCache: new IamLRUCache<AccessControl.IPolicy[]>(100, 60_000),
    policyCache: new IamLRUCache<AccessControl.IPolicy[]>(100, 60_000),
    rbacPolicyCache: new IamLRUCache<AccessControl.IPolicy>(100, 60_000),
    roleCache: new IamLRUCache<AccessControl.IRole[]>(100, 60_000),
    subjectCache: new IamLRUCache<IamRequest.ISubject>(100, 60_000),
  }
}

describe('an invalidation drops in-flight subject loads', () => {
  it('a narrowed invalidation clears slots the subjectCache sweep cannot see', () => {
    const bag = makeBag()
    // In flight, so not in subjectCache: the sweep cannot know which roles this load returns.
    bag.inFlight.subjects.set('u-loading', Promise.resolve({ attributes: {}, id: 'u-loading', roles: [] }))
    invalidateRoles(bag, 'editor', { broadcast: false })
    expect(bag.inFlight.subjects.size).toBe(0)
  })

  it('a resolved subject holding an unrelated role is still spared', () => {
    // Narrowing still applies to entries the sweep can inspect; this must not become a wholesale clear.
    const bag = makeBag()
    bag.roleCache.set('all', [
      { id: 'editor', name: 'Editor', permissions: [] },
      { id: 'viewer', name: 'Viewer', permissions: [] },
    ])
    bag.subjectCache.set('u-editor', { attributes: {}, id: 'u-editor', roles: ['editor'] })
    bag.subjectCache.set('u-viewer', { attributes: {}, id: 'u-viewer', roles: ['viewer'] })
    invalidateRoles(bag, 'editor', { broadcast: false })
    expect({
      editor: bag.subjectCache.get('u-editor'),
      viewer: bag.subjectCache.get('u-viewer')?.id,
    }).toEqual({ editor: undefined, viewer: 'u-viewer' })
  })

  it.each(['invalidateRoles', 'invalidateSubject'] as const)(
    'end-to-end: a role revoked mid-load does not come back with a full TTL, after %s',
    async (call) => {
      /** Parks AFTER the read, so the load holds pre-revocation data while we revoke. */
      class ParkingAdapter extends IamMemoryAdapter<'read', 'post', Role, string> {
        release: () => void = () => {}
        private _gate: Promise<void> | null = null

        park(): void {
          this._gate = new Promise<void>((resolve) => {
            this.release = resolve
          })
        }

        override async getSubjectRoles(id: string, opts?: IamAdapter.IReadOptions): Promise<Role[]> {
          const roles = await super.getSubjectRoles(id, opts)
          const gate = this._gate
          if (gate) {
            this._gate = null
            await gate
          }
          return roles
        }
      }

      const adapter = new ParkingAdapter({
        assignments: { u1: ['editor'] },
        roles: [{ id: 'editor', name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] }],
      })
      const engine = new IamEngine({ adapter })

      expect(await engine.check('u1', 'read', { attributes: {}, type: 'post' })).toBe(true)
      engine.cache.invalidateSubject('u1')

      adapter.park()
      const inFlight = engine.check('u1', 'read', { attributes: {}, type: 'post' })
      // The revoke lands while that load is parked holding ['editor'].
      await adapter.revokeRole('u1', 'editor')
      if (call === 'invalidateRoles') engine.cache.invalidateRoles('editor')
      else engine.cache.invalidateSubject('u1')
      adapter.release()
      await inFlight

      expect(await engine.check('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
    },
  )
})

describe('invalidateRoles outdates what is still being built', () => {
  const POST = { attributes: {}, type: 'post' }
  const READ_POST = [{ action: 'read', resource: 'post' }]
  // 40 roles ahead of another put it past the first 32-bit word of the grant masks.
  const pads = Array.from({ length: 40 }, (_, i) => ({ id: `pad-${i}`, name: 'Pad', permissions: [] }))

  /** Runs `change` while `read` waits for the policies, and returns the answers before and after it. */
  async function changeMidBuild(
    adapter: IamMemoryAdapter,
    change: () => Promise<void>,
    engine: Pick<IamEngine, 'cache' | 'can'> = new IamEngine({ adapter }),
    read = () => engine.can('u1', 'read', POST),
  ): Promise<{ after: boolean; before: boolean }> {
    const before = await read()

    let parked = (): void => {}
    let release = (): void => {}
    const isParked = new Promise<void>((resolve) => {
      parked = resolve
    })
    const isReleased = new Promise<void>((resolve) => {
      release = resolve
    })
    const listPolicies = adapter.listPolicies.bind(adapter)
    adapter.listPolicies = async (opts) => {
      adapter.listPolicies = listPolicies
      parked()
      await isReleased
      return listPolicies(opts)
    }

    // Only what the policies are part of needs rebuilding now. It reads the cached roles, then waits for the policies.
    engine.cache.invalidatePolicies()
    const inFlight = read()
    await isParked
    await change()
    engine.cache.invalidateRoles()
    release()
    await inFlight
    return { after: await read(), before }
  }

  it('a permission dropped mid-build is gone from the next check', async () => {
    const editor = { id: 'editor', name: 'Editor' }
    const adapter = new IamMemoryAdapter({
      assignments: { u1: ['editor'] },
      roles: [...pads, { ...editor, permissions: READ_POST }],
    })
    const drop = () => adapter.saveRole({ ...editor, permissions: [] })
    expect(await changeMidBuild(adapter, drop)).toEqual({ after: false, before: true })
  })

  // The interpreter reads the roles as a policy of their own, which is kept apart from the table.
  it.each(['and', 'allow-overrides', 'first-applicable'] as const)(
    'nor does the interpreter keep it, under `%s`',
    async (policyCombine) => {
      const editor = { id: 'editor', name: 'Editor' }
      for (const ask of ['can', 'explain'] as const) {
        const adapter = new IamMemoryAdapter<string, string, string, string>({
          assignments: { u1: ['editor'] },
          roles: [{ ...editor, permissions: READ_POST }],
        })
        const engine = new IamEngine<string, string, string, string, 'development'>({
          adapter,
          mode: 'development',
          policyCombine,
        })
        const read = async () =>
          ask === 'can' ? engine.can('u1', 'read', POST) : (await engine.explain('u1', 'read', POST)).decision.allowed
        const drop = () => adapter.saveRole({ ...editor, permissions: [] })
        expect([ask, await changeMidBuild(adapter, drop, engine, read)]).toEqual([ask, { after: false, before: true }])
      }
    },
  )

  it('a role added mid-build, past the 32nd, counts in the next check', async () => {
    const first: AccessControl.IRole = { id: 'first', name: 'First', permissions: READ_POST }
    const adapter = new IamMemoryAdapter({ roles: [first] })
    const grow = async () => {
      for (const role of [...pads, { id: 'late', name: 'Late', permissions: READ_POST }]) await adapter.saveRole(role)
      await adapter.assignRole('u1', 'late')
    }
    expect(await changeMidBuild(adapter, grow)).toEqual({ after: true, before: false })
  })
})

// An invalidation drops the subject loads in flight, so none of them is joined or cached once it lands. It must not drop
// them from the count `maxConcurrentSubjectLoads` keeps: while the store has not answered, each still holds a socket or
// a place in its queue, and a store that hangs would otherwise get a new set of reads after every clear.
describe('subject loads an invalidation drops still count against maxConcurrentSubjectLoads', () => {
  /** An engine over a store whose subject reads hang until the test answers them, with room for one load. */
  function hanging() {
    let deliver: (event: unknown) => void = () => {}
    const held: ((roles: string[]) => void)[] = []
    const inner = new IamMemoryAdapter({
      assignments: { u1: ['viewer'], u2: ['viewer'] },
      roles: [{ id: 'viewer', name: 'V', permissions: [{ action: 'read', resource: 'post' }] }],
    })
    const adapter = new Proxy(inner, {
      get(target, prop, receiver) {
        const value = Reflect.get(target, prop, receiver)
        if (prop !== 'getSubjectRoles' || typeof value !== 'function') return value
        return () => new Promise<string[]>((resolve) => held.push(resolve))
      },
    }) as IamAdapter.IAdapter
    const engine = new IamEngine({
      adapter,
      adapterTimeoutMs: 0,
      invalidator: {
        publish: () => {},
        subscribe: (handler) => {
          deliver = (event) => handler(event as never)
          return () => {}
        },
      },
      maxConcurrentSubjectLoads: 1,
      mode: 'production',
    })
    return { deliver: (event: unknown) => deliver(event), engine, held }
  }

  const POST = { attributes: {}, type: 'post' }
  const tick = () => new Promise((resolve) => setTimeout(resolve, 0))

  it.each<[string, (setup: ReturnType<typeof hanging>) => unknown]>([
    ['cache.invalidate()', ({ engine }) => engine.cache.invalidate()],
    ['cache.invalidateRoles()', ({ engine }) => engine.cache.invalidateRoles()],
    ["cache.invalidateRoles('viewer')", ({ engine }) => engine.cache.invalidateRoles('viewer')],
    ["cache.invalidateSubject('u1')", ({ engine }) => engine.cache.invalidateSubject('u1')],
    ['an admin write to a subject', ({ engine }) => engine.admin.setAttributes('u9', { plan: 'pro' })],
    ['a peer that changed the roles', ({ deliver }) => deliver({ kind: 'roles' })],
    ['a peer that changed u1', ({ deliver }) => deliver({ kind: 'subject', subjectId: 'u1' })],
    ['a peer whose event cannot be placed', ({ deliver }) => deliver({ kind: 'nonsense' })],
  ])('after %s', async (_label, clear) => {
    const setup = hanging()
    const { engine, held } = setup
    const first = engine.can('u1', 'read', POST)
    await tick()
    expect(held).toHaveLength(1)
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      await clear(setup)
    } finally {
      warn.mockRestore()
    }
    // The store still holds the first read, so the next load is shed rather than sent.
    expect(await engine.can('u2', 'read', POST)).toBe(false)
    expect(held).toHaveLength(1)
    held[0]?.(['viewer'])
    expect(await first).toBe(true)
    // Answered, it counts no more.
    const next = engine.can('u2', 'read', POST)
    await tick()
    held[1]?.(['viewer'])
    expect(await next).toBe(true)
  })
})
