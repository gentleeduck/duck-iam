import { describe, expect, it, vi } from 'vitest'

// The package ships an ESM and a CommonJS build, and an app can load both, or two versions. Each copy has its own
// process-wide regex and path caches, and `iamFlushSharedCaches` cleared only those of the copy it came from.

describe('iamFlushSharedCaches', () => {
  it('clears the shared caches of another copy of the package loaded in the same process', async () => {
    const { iamFlushSharedCaches } = await import('../engine')
    vi.resetModules()
    const otherResolve = await import('../../resolve/resolve')
    const otherConditions = await import('../../conditions/conditions.libs')
    otherResolve.pathCache.set('subject.id', ['subject', 'id'])
    otherConditions.getCachedRegex('^a+$')
    expect([otherResolve.pathCache.size, otherConditions.regexCache.size]).toEqual([1, 1])

    iamFlushSharedCaches()

    expect([otherResolve.pathCache.size, otherConditions.regexCache.size]).toEqual([0, 0])
  })

  it('clears its own copy too', async () => {
    vi.resetModules()
    const { iamFlushSharedCaches } = await import('../engine')
    const { pathCache } = await import('../../resolve/resolve')
    pathCache.set('subject.id', ['subject', 'id'])

    iamFlushSharedCaches()

    expect(pathCache.size).toBe(0)
  })

  it('clears the rest when one copy fails to clear, and reports it', async () => {
    vi.resetModules()
    const { iamFlushSharedCaches } = await import('../engine')
    const { pathCache } = await import('../../resolve/resolve')
    const registry = Reflect.get(globalThis, Symbol.for('@gentleduck/iam:shared-caches')) as Set<() => void>
    const broken = () => {
      throw new Error('cannot clear')
    }
    registry.add(broken)
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {})
    pathCache.set('subject.id', ['subject', 'id'])
    try {
      iamFlushSharedCaches()
      expect(pathCache.size).toBe(0)
      expect(errors).toHaveBeenCalledTimes(1)
    } finally {
      registry.delete(broken)
      errors.mockRestore()
    }
  })
})
