import { afterEach, describe, expect, it, vi } from 'vitest'
import { IamLRUCache } from '../../../shared/cache'
import type { AccessControl, IamRequest } from '../../types'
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
