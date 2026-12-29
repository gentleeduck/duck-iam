import { describe, expect, it } from 'vitest'
import type { IamPrimitives } from '../../../core/types'
import { type IamRedis, IamRedisAdapter } from '../index'

/** Minimal in-memory ILike: only the string commands setSubjectAttributes touches. */
function fakeRedis(): IamRedis.ILike {
  const strings = new Map<string, string>()
  const unused = async () => {
    throw new Error('not exercised')
  }
  return {
    get: async (k) => strings.get(k) ?? null,
    set: async (k, v) => {
      strings.set(k, v)
      return 'OK'
    },
    del: async (...ks) => ks.reduce((n, k) => n + (strings.delete(k) ? 1 : 0), 0),
    hset: unused,
    hget: unused,
    hdel: unused,
    hkeys: unused,
    hvals: unused,
    hgetall: unused,
    sadd: unused,
    srem: unused,
    smembers: unused,
  }
}

describe('IamRedisAdapter direct-call input shape', () => {
  it('rejects a string attrs value (the spread-to-chars class)', async () => {
    const adapter = new IamRedisAdapter<string, string, string, string>({ client: fakeRedis() })
    await expect(
      adapter.setSubjectAttributes('user-1', 'admin=true' as unknown as IamPrimitives.Attributes),
    ).rejects.toThrow('IAM_ATTRIBUTES_INVALID')
  })

  it('does not corrupt existing attributes on a rejected call', async () => {
    const adapter = new IamRedisAdapter<string, string, string, string>({ client: fakeRedis() })
    await adapter.setSubjectAttributes('user-1', { tier: 'gold' })
    await expect(adapter.setSubjectAttributes('user-1', [1] as unknown as IamPrimitives.Attributes)).rejects.toThrow()
    expect(await adapter.getSubjectAttributes('user-1')).toEqual({ tier: 'gold' })
  })
})

describe('an empty scope is refused rather than stored as a global assignment', () => {
  function setRedis(): IamRedis.ILike {
    const sets = new Map<string, Set<string>>()
    // `assignRole` looks the role up first, so the hash commands are real here, not `unused`.
    const hashes = new Map<string, Map<string, string>>()
    const unused = async () => {
      throw new Error('not exercised')
    }
    return {
      del: async () => 0,
      get: unused,
      hdel: unused,
      hget: async (k, f) => hashes.get(k)?.get(f) ?? null,
      hgetall: unused,
      hkeys: unused,
      hset: async (k, f, v) => {
        const h = hashes.get(k) ?? new Map<string, string>()
        hashes.set(k, h)
        const fresh = h.has(f) ? 0 : 1
        h.set(f, v)
        return fresh
      },
      hvals: unused,
      sadd: async (k, ...members) => {
        const set = sets.get(k) ?? new Set<string>()
        sets.set(k, set)
        let added = 0
        for (const m of members) if (!set.has(m)) set.add(m), added++
        return added
      },
      set: unused,
      smembers: async (k) => [...(sets.get(k) ?? [])],
      srem: async () => 0,
    }
  }

  it('assignRole with scope "" throws instead of granting globally', async () => {
    const adapter = new IamRedisAdapter<string, string, string, string>({ client: setRedis() })
    await adapter.saveRole({ id: 'editor', name: 'Editor', permissions: [] })
    await expect(adapter.assignRole('user-1', 'editor', '')).rejects.toThrow('IAM_SCOPE_INVALID')
  })

  it('an omitted scope is still a global assignment', async () => {
    const adapter = new IamRedisAdapter<string, string, string, string>({ client: setRedis() })
    await adapter.saveRole({ id: 'editor', name: 'Editor', permissions: [] })
    await adapter.assignRole('user-1', 'editor')
    expect(await adapter.getSubjectRoles('user-1')).toEqual(['editor'])
  })

  it('a real scope stays scoped', async () => {
    const adapter = new IamRedisAdapter<string, string, string, string>({ client: setRedis() })
    await adapter.saveRole({ id: 'editor', name: 'Editor', permissions: [] })
    await adapter.assignRole('user-1', 'editor', 'org-1')
    expect(await adapter.getSubjectRoles('user-1')).toEqual([])
    expect(await adapter.getSubjectScopedRoles('user-1')).toEqual([{ role: 'editor', scope: 'org-1' }])
  })
})

// An option the adapter does not read was ignored, so a tenant adapter given `prefix` read and wrote the root's keys.
describe('IamRedisAdapter options', () => {
  it.each([
    ['prefix', 'keyPrefix'],
    ['migrateLegacy', 'migrateLegacyAssignments'],
    ['onPolicyErrors', 'onPolicyError'],
  ])('refuses the unknown option %s, naming the one it is nearest', (key, nearest) => {
    const config = { [key]: 'tenant-a:', client: fakeRedis() } as unknown as IamRedis.IConfig
    expect(() => new IamRedisAdapter(config)).toThrow(
      expect.objectContaining({
        code: 'IAM_ENGINE_INVALID_CONFIG',
        meta: expect.objectContaining({ field: key, got: 'unknown option', nearest }),
      }),
    )
  })

  it.each([
    ['null', null],
    ['an array', []],
  ])('refuses a config that is %s', (_label, config) => {
    expect(() => new IamRedisAdapter(config as unknown as IamRedis.IConfig)).toThrow(
      expect.objectContaining({
        code: 'IAM_ENGINE_INVALID_CONFIG',
        meta: expect.objectContaining({ field: 'config' }),
      }),
    )
  })

  it('reads a keyPrefix a class defines, so a tenant keeps to its own keys', async () => {
    const client = fakeRedis()
    class Config {
      readonly client = client
      get keyPrefix(): string {
        return 'tenant-a:'
      }
    }
    const tenant = new IamRedisAdapter(new Config() as unknown as IamRedis.IConfig)
    await tenant.setSubjectAttributes('u', { suspended: true })
    expect(await client.get('tenant-a:attrs:u')).toBe('{"suspended":true}')
  })
})
