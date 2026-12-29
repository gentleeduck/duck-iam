import { afterEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamLRUCache } from '../../../shared/cache'
import type { AccessControl, IamRequest } from '../../types'
import { IamEngine } from '../engine'
import { disposeInvalidator, preloadEngine, runHealthCheck } from '../engine.lifecycle'
import type { IIamCachesForStats } from '../engine.stats'

function caches(): IIamCachesForStats {
  return {
    policyCache: new IamLRUCache<AccessControl.IPolicy[]>(100, 60_000),
    roleCache: new IamLRUCache<AccessControl.IRole[]>(100, 60_000),
    rbacPolicyCache: new IamLRUCache<AccessControl.IPolicy>(100, 60_000),
    mergedPolicyCache: new IamLRUCache<AccessControl.IPolicy[]>(100, 60_000),
    subjectCache: new IamLRUCache<IamRequest.ISubject>(100, 60_000),
  }
}

afterEach(() => {
  vi.restoreAllMocks()
})

describe('runHealthCheck', () => {
  it('reports a probe that succeeds, how long it took, and no error', async () => {
    vi.spyOn(performance, 'now').mockReturnValueOnce(1_000).mockReturnValueOnce(1_042.4)
    const h = await runHealthCheck(caches(), async () => {})
    expect(h).toStrictEqual({ adapter: 'ok', adapterLatencyMs: 42, cacheHitRate: 0, ok: true })
  })

  it('returns ok=false + lastError when the probe throws', async () => {
    const h = await runHealthCheck(caches(), async () => {
      throw new Error('adapter down')
    })
    expect(h.ok).toBe(false)
    expect(h.adapter).toBe('fail')
    expect(h.lastError).toBe('adapter down')
  })

  it('reports cacheHitRate from the stats snapshot', async () => {
    const c = caches()
    c.policyCache.set('a', [])
    c.policyCache.get('a')
    c.policyCache.get('z')
    const h = await runHealthCheck(c, async () => {})
    expect(h.cacheHitRate).toBeCloseTo(0.5, 5)
  })

  it('handles non-Error throws via String() coercion', async () => {
    const h = await runHealthCheck(caches(), async () => {
      // biome-ignore lint/suspicious/noExplicitAny: test fixture intentionally throws a non-Error value
      throw 'plain string' as any
    })
    expect(h.lastError).toBe('plain string')
  })
})

describe('preloadEngine', () => {
  const loaders = () => ({
    loadForChecks: vi.fn(async () => {}),
    loadPolicies: vi.fn(async () => []),
    loadRoles: vi.fn(async () => []),
  })

  it('gets the checks ready and reads the policies; skips the roles when the validator flag is false', async () => {
    const load = loaders()
    await preloadEngine({ ...load, loadValidator: false })
    expect(load.loadForChecks).toHaveBeenCalledTimes(1)
    expect(load.loadPolicies).toHaveBeenCalledTimes(1)
    expect(load.loadRoles).not.toHaveBeenCalled()
  })

  it('reads roles too when the validator flag is true', async () => {
    const load = loaders()
    await preloadEngine({ ...load, loadValidator: true })
    expect(load.loadForChecks).toHaveBeenCalledTimes(1)
    expect(load.loadPolicies).toHaveBeenCalledTimes(1)
    expect(load.loadRoles).toHaveBeenCalledTimes(1)
  })

  it.each(['loadForChecks', 'loadPolicies'] as const)('rejects when %s rejects', async (name) => {
    const broken = { ...loaders(), [name]: async () => Promise.reject(new Error('boom')) }
    await expect(preloadEngine({ ...broken, loadValidator: false })).rejects.toThrow('boom')
  })
})

describe('disposeInvalidator', () => {
  it('calls the unsub fn and returns { unsub: null }', () => {
    const unsub = vi.fn()
    const out = disposeInvalidator(unsub)
    expect(unsub).toHaveBeenCalled()
    expect(out.unsub).toBeNull()
  })

  it('no-ops when invalidatorUnsub is null', () => {
    const out = disposeInvalidator(null)
    expect(out.unsub).toBeNull()
  })

  const broken = () => {
    throw new Error('boom')
  }

  it('says when the unsub fn throws, and does not throw itself', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    expect(disposeInvalidator(broken)).toEqual({ unsub: null })
    expect(warn.mock.calls).toEqual([
      [
        '[@gentleduck/iam:engine] the invalidator teardown threw; this engine may keep receiving invalidations ' +
          'after being released. (boom)',
      ],
    ])
  })

  it('does not throw when the console does either', () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {
      throw new Error('stdout closed')
    })
    expect(disposeInvalidator(broken)).toEqual({ unsub: null })
  })
})

// Next 14.0 to 14.1.2 run middleware in a sandbox with no `performance`. The health probe read `performance.now()`
// bare, so it threw there instead of answering.
describe('runHealthCheck where the runtime has no performance clock', () => {
  it('times the probe on the wall clock instead', async () => {
    vi.resetModules()
    vi.stubGlobal('performance', undefined)
    try {
      const lifecycle = await import('../engine.lifecycle')
      const { IamLRUCache: Cache } = await import('../../../shared/cache')
      const bare: IIamCachesForStats = {
        mergedPolicyCache: new Cache<AccessControl.IPolicy[]>(100, 60_000),
        policyCache: new Cache<AccessControl.IPolicy[]>(100, 60_000),
        rbacPolicyCache: new Cache<AccessControl.IPolicy>(100, 60_000),
        roleCache: new Cache<AccessControl.IRole[]>(100, 60_000),
        subjectCache: new Cache<IamRequest.ISubject>(100, 60_000),
      }
      const h = await lifecycle.runHealthCheck(bare, async () => {})
      expect(h).toMatchObject({ adapter: 'ok', ok: true })
      expect(h.adapterLatencyMs).toBeGreaterThanOrEqual(0)
    } finally {
      vi.unstubAllGlobals()
      vi.resetModules()
    }
  })
})

// An engine released with dispose() hears no peer's revoke and tells no peer of its own, yet answers checks, and its
// health report looked the same as before. A server that went on taking requests after dispose(), which a SIGTERM
// handler that only disposes allows, served answers no invalidation reached and looked healthy.
describe('healthCheck of an engine released with dispose()', () => {
  const adapter = () =>
    new IamMemoryAdapter({ policies: [], roles: [{ id: 'viewer', name: 'Viewer', permissions: [] }] })
  const invalidator = (status?: () => { subscribed: boolean }) => ({
    publish: vi.fn(),
    subscribe: vi.fn(() => () => {}),
    ...(status !== undefined && { status }),
  })

  it.each([
    ['one that reports it is subscribed', () => invalidator(() => ({ subscribed: true }))],
    ['one with no status', () => invalidator()],
  ])('says the invalidator is no longer subscribed, for %s', async (_label, make) => {
    const engine = new IamEngine({ adapter: adapter(), invalidator: make() })
    expect((await engine.healthCheck()).invalidator).toBeUndefined()
    engine.dispose()
    expect((await engine.healthCheck()).invalidator).toEqual({ subscribed: false })
    engine.dispose()
    expect((await engine.healthCheck()).invalidator).toEqual({ subscribed: false })
  })

  it('publishes nothing afterwards, as before', async () => {
    const attached = invalidator(() => ({ subscribed: true }))
    const engine = new IamEngine({ adapter: adapter(), invalidator: attached })
    engine.dispose()
    await engine.admin.assignRole('u1', 'viewer')
    engine.cache.invalidate()
    expect(attached.publish).not.toHaveBeenCalled()
  })

  it('reports what is attached once another invalidator is, or none when it is detached', async () => {
    const engine = new IamEngine({ adapter: adapter(), invalidator: invalidator(() => ({ subscribed: true })) })
    engine.dispose()
    engine.setInvalidator(invalidator(() => ({ subscribed: true })))
    expect((await engine.healthCheck()).invalidator).toBeUndefined()
    engine.dispose()
    engine.setInvalidator(null)
    expect((await engine.healthCheck()).invalidator).toBeUndefined()
  })

  it('CONTROL: an engine that never had an invalidator reports none', async () => {
    const engine = new IamEngine({ adapter: adapter() })
    engine.dispose()
    expect((await engine.healthCheck()).invalidator).toBeUndefined()
  })
})
