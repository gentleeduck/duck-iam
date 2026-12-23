import { beforeEach, describe, expect, it } from 'vitest'
import type { IamEngine } from '../../../core'
import { hasIamErrorCode } from '../../../core/errors'
import type { AccessControl, IamAdapter } from '../../../core/types'
import { runAdapterCompliance } from '../../__compliance__/compliance'
import { runEngineCapabilityCompliance } from '../../__compliance__/engine-capability'
import { OPTIONAL_SUPPORT } from '../../__compliance__/optional-support'
import { type IamRedis, IamRedisAdapter, iamRedisAdapter } from '../index'

type A = 'read' | 'write'
type R = 'post' | 'comment'
type Ro = 'viewer' | 'editor'
type S = 'org-1' | 'org-2'

/** Redis's `KEYS` glob as a RegExp: `*`, `?`, `[...]` (`!`/`^` negate) and `\` escapes; anything else is literal. */
function redisGlob(pattern: string): RegExp {
  let out = '^'
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]
    if (ch === '\\') {
      i += 1
      out += pattern[i] === undefined ? '\\\\' : pattern[i]!.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    } else if (ch === '*') out += '.*'
    else if (ch === '?') out += '.'
    else if (ch === '[') {
      const close = pattern.indexOf(']', i + 1)
      if (close === -1) out += '\\['
      else {
        const body = pattern.slice(i + 1, close)
        out += `[${body.startsWith('!') ? `^${body.slice(1)}` : body}]`
        i = close
      }
    } else out += ch!.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  }
  return new RegExp(`${out}$`)
}

class AuthFakeRedis implements IamRedis.ILike {
  private strings = new Map<string, string>()
  private hashes = new Map<string, Map<string, string>>()
  private sets = new Map<string, Set<string>>()

  async get(key: string): Promise<string | null> {
    return this.strings.get(key) ?? null
  }
  async set(key: string, value: string): Promise<unknown> {
    this.strings.set(key, value)
    return 'OK'
  }
  async del(...keys: string[]): Promise<number> {
    let n = 0
    for (const k of keys) {
      if (this.strings.delete(k)) n++
      if (this.hashes.delete(k)) n++
      if (this.sets.delete(k)) n++
    }
    return n
  }
  async hset(key: string, field: string, value: string): Promise<number> {
    if (!this.hashes.has(key)) this.hashes.set(key, new Map())
    const h = this.hashes.get(key)!
    const fresh = !h.has(field)
    h.set(field, value)
    return fresh ? 1 : 0
  }
  async hget(key: string, field: string): Promise<string | null> {
    return this.hashes.get(key)?.get(field) ?? null
  }
  async hdel(key: string, ...fields: string[]): Promise<number> {
    const h = this.hashes.get(key)
    if (!h) return 0
    let n = 0
    for (const f of fields) if (h.delete(f)) n++
    return n
  }
  async hkeys(key: string): Promise<string[]> {
    return Array.from(this.hashes.get(key)?.keys() ?? [])
  }
  async hvals(key: string): Promise<string[]> {
    return Array.from(this.hashes.get(key)?.values() ?? [])
  }
  async hgetall(key: string): Promise<Record<string, string>> {
    const out: Record<string, string> = {}
    for (const [k, v] of this.hashes.get(key)?.entries() ?? []) out[k] = v
    return out
  }
  async sadd(key: string, ...members: string[]): Promise<number> {
    if (!this.sets.has(key)) this.sets.set(key, new Set())
    const s = this.sets.get(key)!
    let n = 0
    for (const m of members) {
      if (!s.has(m)) {
        s.add(m)
        n++
      }
    }
    return n
  }
  async srem(key: string, ...members: string[]): Promise<number> {
    const s = this.sets.get(key)
    if (!s) return 0
    let n = 0
    for (const m of members) if (s.delete(m)) n++
    return n
  }
  async smembers(key: string): Promise<string[]> {
    return Array.from(this.sets.get(key) ?? [])
  }
  /**
   * `KEYS`, so `deleteRole` takes the path real clients take.
   * NOTE: matches Redis globs, not `startsWith`, or an unescaped glob character in a key prefix would pass here.
   */
  async keys(pattern: string): Promise<string[]> {
    const all = [...this.strings.keys(), ...this.hashes.keys(), ...this.sets.keys()]
    return all.filter((k) => redisGlob(pattern).test(k))
  }

  // helpers for assertions
  rawHash(key: string): Map<string, string> | undefined {
    return this.hashes.get(key)
  }
  rawSet(key: string): Set<string> | undefined {
    return this.sets.get(key)
  }
}

/** Text as Redis keeps it, in UTF-8: a lone surrogate comes back as U+FFFD. */
const wire = (text: string): string => Buffer.from(text, 'utf8').toString('utf8')

/** {@link AuthFakeRedis} that sends every key, field and value through UTF-8, as Redis and ioredis do. */
class Utf8FakeRedis extends AuthFakeRedis {
  async get(key: string): Promise<string | null> {
    return super.get(wire(key))
  }
  async set(key: string, value: string): Promise<unknown> {
    return super.set(wire(key), wire(value))
  }
  async hset(key: string, field: string, value: string): Promise<number> {
    return super.hset(wire(key), wire(field), wire(value))
  }
  async hget(key: string, field: string): Promise<string | null> {
    return super.hget(wire(key), wire(field))
  }
  async hdel(key: string, ...fields: string[]): Promise<number> {
    return super.hdel(wire(key), ...fields.map(wire))
  }
  async hgetall(key: string): Promise<Record<string, string>> {
    return super.hgetall(wire(key))
  }
  async sadd(key: string, ...members: string[]): Promise<number> {
    return super.sadd(wire(key), ...members.map(wire))
  }
  async srem(key: string, ...members: string[]): Promise<number> {
    return super.srem(wire(key), ...members.map(wire))
  }
  async smembers(key: string): Promise<string[]> {
    return super.smembers(wire(key))
  }
}

// IamAdapter compliance - fresh AuthFakeRedis per call.
runAdapterCompliance('IamRedisAdapter', () => new IamRedisAdapter({ client: new AuthFakeRedis() }), {
  supports: OPTIONAL_SUPPORT.IamRedisAdapter,
})

// No in-place update here, so every scope move runs the engine's fallback.
runEngineCapabilityCompliance('IamRedisAdapter', () => new IamRedisAdapter({ client: new AuthFakeRedis() }))

describe('IamRedisAdapter', () => {
  let redis: AuthFakeRedis
  let adapter: IamRedisAdapter<A, R, Ro, S>

  beforeEach(() => {
    redis = new AuthFakeRedis()
    adapter = new IamRedisAdapter<A, R, Ro, S>({ client: redis })
  })

  describe('IamAdapter.IPolicyStore', () => {
    const policy: AccessControl.IPolicy<A, R, Ro> = {
      id: 'p1',
      name: 'Test',
      description: 'desc',
      version: 2,
      algorithm: 'deny-overrides',
      rules: [],
      targets: { actions: ['read'] },
    }

    it('listPolicies starts empty', async () => {
      expect(await adapter.listPolicies()).toEqual([])
    })

    it('savePolicy + listPolicies roundtrip', async () => {
      await adapter.savePolicy(policy)
      const list = await adapter.listPolicies()
      expect(list).toEqual([policy])
    })

    it('getPolicy returns null when missing', async () => {
      expect(await adapter.getPolicy('nope')).toBeNull()
    })

    it('getPolicy returns saved policy', async () => {
      await adapter.savePolicy(policy)
      expect(await adapter.getPolicy('p1')).toEqual(policy)
    })

    it('savePolicy overwrites existing', async () => {
      await adapter.savePolicy(policy)
      await adapter.savePolicy({ ...policy, name: 'Updated' })
      const got = await adapter.getPolicy('p1')
      expect(got?.name).toBe('Updated')
      expect(redis.rawHash('policies')?.size).toBe(1)
    })

    it('deletePolicy removes', async () => {
      await adapter.savePolicy(policy)
      await adapter.deletePolicy('p1')
      expect(await adapter.listPolicies()).toEqual([])
    })

    it('stores under prefixed key when keyPrefix set', async () => {
      const prefixed = new IamRedisAdapter<A, R, Ro, S>({ client: redis, keyPrefix: 'iam:' })
      await prefixed.savePolicy(policy)
      expect(redis.rawHash('iam:policies')).toBeDefined()
      expect(redis.rawHash('policies')).toBeUndefined()
    })
  })

  describe('IamAdapter.IRoleStore', () => {
    const role: AccessControl.IRole<A, R, Ro, S> = {
      id: 'editor',
      name: 'Editor',
      description: 'Can edit',
      permissions: [{ action: 'write', resource: 'post' }],
      inherits: ['viewer'] as Ro[],
      scope: 'org-1',
      metadata: { color: 'blue' },
    }

    it('listRoles empty', async () => {
      expect(await adapter.listRoles()).toEqual([])
    })

    it('saveRole + getRole roundtrip', async () => {
      await adapter.saveRole(role)
      expect(await adapter.getRole('editor')).toEqual(role)
    })

    it('getRole null when missing', async () => {
      expect(await adapter.getRole('nope')).toBeNull()
    })

    it('saveRole overwrites', async () => {
      await adapter.saveRole(role)
      await adapter.saveRole({ ...role, name: 'New' })
      const got = await adapter.getRole('editor')
      expect(got?.name).toBe('New')
      expect(redis.rawHash('roles')?.size).toBe(1)
    })

    it('deleteRole removes', async () => {
      await adapter.saveRole(role)
      await adapter.deleteRole('editor')
      expect(await adapter.listRoles()).toEqual([])
    })

    it('listRoles returns multiple', async () => {
      await adapter.saveRole(role)
      await adapter.saveRole({ id: 'viewer', name: 'V', permissions: [] })
      const list = await adapter.listRoles()
      expect(list).toHaveLength(2)
    })
  })

  describe('IamAdapter.ISubjectStore', () => {
    // `assignRole` refuses an unstored role, so store the ones granted below.
    beforeEach(async () => {
      await adapter.saveRole({ id: 'editor' as Ro, name: 'Editor', permissions: [] })
      await adapter.saveRole({ id: 'viewer' as Ro, name: 'Viewer', permissions: [] })
    })

    it('getSubjectRoles empty when none assigned', async () => {
      expect(await adapter.getSubjectRoles('user-1')).toEqual([])
    })

    it('assignRole + getSubjectRoles', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      expect(await adapter.getSubjectRoles('user-1')).toEqual(['editor'])
    })

    it('assignRole is idempotent (set semantics)', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro)
      expect(await adapter.getSubjectRoles('user-1')).toEqual(['editor'])
    })

    it('getSubjectRoles dedups across scopes', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-2')
      expect(await adapter.getSubjectRoles('user-1')).toEqual(['editor'])
    })

    it('getSubjectScopedRoles only returns scoped', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      await adapter.assignRole('user-1', 'viewer' as Ro, 'org-2')
      const scoped = await adapter.getSubjectScopedRoles('user-1')
      expect(scoped).toHaveLength(2)
      expect(scoped).toContainEqual({ role: 'editor', scope: 'org-1' })
      expect(scoped).toContainEqual({ role: 'viewer', scope: 'org-2' })
    })

    it('revokeRole without scope removes all matching role assignments', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-2')
      await adapter.assignRole('user-1', 'viewer' as Ro)
      await adapter.revokeRole('user-1', 'editor' as Ro)
      const remaining = await adapter.getSubjectRoles('user-1')
      expect(remaining).toEqual(['viewer'])
    })

    it('revokeRole with scope only clears matching scoped assignment', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      await adapter.revokeRole('user-1', 'editor' as Ro, 'org-1')
      const scoped = await adapter.getSubjectScopedRoles('user-1')
      expect(scoped).toEqual([])
      expect(await adapter.getSubjectRoles('user-1')).toEqual(['editor'])
    })

    it('revokeRole no-op when role not assigned', async () => {
      await adapter.revokeRole('user-1', 'editor' as Ro)
      expect(await adapter.getSubjectRoles('user-1')).toEqual([])
    })

    it('getSubjectAttributes returns {} when missing', async () => {
      expect(await adapter.getSubjectAttributes('nobody')).toEqual({})
    })

    it('setSubjectAttributes stores and merges', async () => {
      await adapter.setSubjectAttributes('user-1', { team: 'A' })
      await adapter.setSubjectAttributes('user-1', { plan: 'pro' })
      expect(await adapter.getSubjectAttributes('user-1')).toEqual({ team: 'A', plan: 'pro' })
    })

    it('setSubjectAttributes overwrites existing keys', async () => {
      await adapter.setSubjectAttributes('user-1', { team: 'A' })
      await adapter.setSubjectAttributes('user-1', { team: 'B' })
      expect((await adapter.getSubjectAttributes('user-1')).team).toBe('B')
    })

    it('getSubjectRoles returns ONLY unscoped roles, not scoped', async () => {
      await adapter.assignRole('user-1', 'viewer' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      expect(await adapter.getSubjectRoles('user-1')).toEqual(['viewer'])
      expect(await adapter.getSubjectScopedRoles('user-1')).toEqual([{ role: 'editor', scope: 'org-1' }])
    })

    it('throws on corrupted attributes JSON instead of returning {}', async () => {
      await redis.set('attrs:user-1', '{not-valid-json')
      await expect(adapter.getSubjectAttributes('user-1')).rejects.toMatchObject({ code: 'IAM_ATTRIBUTES_CORRUPT' })
    })

    it('setSubjectAttributes recovers from corrupt existing blob', async () => {
      // Overwriting is the only way to repair a corrupt blob, so the setter reports it and merges into `{}`.
      await redis.set('attrs:user-1', 'not-json{')
      await adapter.setSubjectAttributes('user-1', { team: 'A' })
      expect(await adapter.getSubjectAttributes('user-1')).toEqual({ team: 'A' })
    })

    it('throws on non-object attributes JSON', async () => {
      await redis.set('attrs:user-1', '"a-string"')
      await expect(adapter.getSubjectAttributes('user-1')).rejects.toMatchObject({ code: 'IAM_ATTRIBUTES_CORRUPT' })
    })

    it('keys are isolated per subject', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-2', 'viewer' as Ro)
      expect(await adapter.getSubjectRoles('user-1')).toEqual(['editor'])
      expect(await adapter.getSubjectRoles('user-2')).toEqual(['viewer'])
    })
  })

  describe('keyPrefix', () => {
    it('namespaces all storage keys', async () => {
      const prefixed = new IamRedisAdapter<A, R, Ro, S>({ client: redis, keyPrefix: 'app1:' })
      await prefixed.savePolicy({ id: 'p1', name: 'P', algorithm: 'deny-overrides', rules: [] })
      await prefixed.saveRole({ id: 'r1' as Ro, name: 'R', permissions: [] })
      await prefixed.assignRole('user-1', 'r1' as Ro)
      await prefixed.setSubjectAttributes('user-1', { x: 1 })

      expect(redis.rawHash('app1:policies')).toBeDefined()
      expect(redis.rawHash('app1:roles')).toBeDefined()
      expect(redis.rawSet('app1:assignments:user-1')).toBeDefined()
      // Default (unprefixed) keys stay empty
      expect(redis.rawHash('policies')).toBeUndefined()
    })

    it('two adapters with different prefixes do not collide', async () => {
      const a1 = new IamRedisAdapter<A, R, Ro, S>({ client: redis, keyPrefix: 'app1:' })
      const a2 = new IamRedisAdapter<A, R, Ro, S>({ client: redis, keyPrefix: 'app2:' })
      await a1.savePolicy({ id: 'p1', name: 'P1', algorithm: 'deny-overrides', rules: [] })
      await a2.savePolicy({ id: 'p1', name: 'P2', algorithm: 'deny-overrides', rules: [] })
      expect((await a1.getPolicy('p1'))?.name).toBe('P1')
      expect((await a2.getPolicy('p1'))?.name).toBe('P2')
    })
  })

  describe('integration with engine', () => {
    it('adapter contract satisfies Engine when used end-to-end', async () => {
      const { IamEngine } = await import('../../../core/engine')
      const engine = new IamEngine<A, R, Ro, S>({ adapter, cacheTTL: 0 })

      await adapter.saveRole({
        id: 'editor' as Ro,
        name: 'Editor',
        permissions: [{ action: 'write', resource: 'post' }],
      })
      await adapter.assignRole('user-1', 'editor' as Ro)

      const allowed = await engine.can('user-1', 'write', { type: 'post', attributes: {} })
      expect(allowed).toBe(true)

      const denied = await engine.can('user-1', 'read', { type: 'post', attributes: {} })
      expect(denied).toBe(false)
    })
  })

  describe('malformed-row handling (P0)', () => {
    // SECURITY: a bad row is reported and thrown, policy or role. A policy row may be the deny; a role row is
    // what a deny selects on. See `iamUnreadablePolicy` and `iamUnreadableRole`.
    it('listPolicies refuses a row whose JSON cannot be parsed', async () => {
      const errors: Array<{ msg: string; ctx: { adapter: string; rowId: string } }> = []
      const adapter = new IamRedisAdapter<A, R, Ro, S>({
        client: redis,
        onPolicyError: (err, ctx) => errors.push({ msg: err.message, ctx }),
      })
      // Seed one valid row + one corrupt row directly into the fake store.
      await redis.hset(
        'policies',
        'good',
        JSON.stringify({
          id: 'good',
          name: 'good',
          algorithm: 'deny-overrides',
          rules: [],
        }),
      )
      await redis.hset('policies', 'bad', '{not valid json')

      // Not `['good']`: returning the readable half could drop a deny without a trace.
      await expect(adapter.listPolicies()).rejects.toThrow('IAM_UNREADABLE_POLICY')
      expect(errors).toHaveLength(1)
      expect(errors[0]?.ctx.rowId).toBe('bad')
    })

    it('listPolicies refuses a row that parses but fails shape validation', async () => {
      const errors: Array<{ rowId: string }> = []
      const adapter = new IamRedisAdapter<A, R, Ro, S>({
        client: redis,
        onPolicyError: (_err, ctx) => errors.push({ rowId: ctx.rowId }),
      })
      // Missing required fields (no `rules`, no `algorithm`).
      await redis.hset('policies', 'shape-bad', JSON.stringify({ id: 'shape-bad', name: 'x' }))

      await expect(adapter.listPolicies()).rejects.toThrow('IAM_UNREADABLE_POLICY')
      expect(errors[0]?.rowId).toBe('shape-bad')
    })

    it('getPolicy throws, and calls onPolicyError, on a malformed row', async () => {
      const errors: Array<{ rowId: string }> = []
      const adapter = new IamRedisAdapter<A, R, Ro, S>({
        client: redis,
        onPolicyError: (_err, ctx) => errors.push({ rowId: ctx.rowId }),
      })
      await redis.hset('policies', 'bad', 'definitely not json')
      // `null` means "no such policy", so a corrupt row must not return it.
      await expect(adapter.getPolicy('bad')).rejects.toThrow('IAM_UNREADABLE_POLICY')
      expect(errors[0]?.rowId).toBe('bad')
    })

    it('listRoles refuses a malformed row rather than continuing past it', async () => {
      const errors: Array<{ rowId: string }> = []
      const adapter = new IamRedisAdapter<A, R, Ro, S>({
        client: redis,
        onPolicyError: (_err, ctx) => errors.push({ rowId: ctx.rowId }),
      })
      await redis.hset('roles', 'good', JSON.stringify({ id: 'good', name: 'g', permissions: [] }))
      await redis.hset('roles', 'bad', JSON.stringify({ name: 'no id' }))
      await expect(adapter.listRoles()).rejects.toThrow('IAM_UNREADABLE_ROLE')
      expect(errors[0]?.rowId).toBe('bad')
    })

    it('falls back to console.warn when no onPolicyError is configured', async () => {
      const adapter = new IamRedisAdapter<A, R, Ro, S>({ client: redis })
      await redis.hset('policies', 'bad', '{not json')
      const warnings: string[] = []
      const orig = console.warn
      console.warn = (...args: unknown[]) => warnings.push(args.map(String).join(' '))
      try {
        // Refusing the read is not a reason to stop naming the row to repair.
        await expect(adapter.listPolicies()).rejects.toThrow('IAM_UNREADABLE_POLICY')
      } finally {
        console.warn = orig
      }
      expect(warnings.some((w) => /\[@gentleduck\/iam:redis\]/.test(w) && /bad/.test(w))).toBe(true)
    })

    // `hget`/`get` return `string | null`; a truthiness check on the value reads a stored "" the same as a
    // missing key. "" is never written by a legitimate save, so it can only mean corruption - which must throw,
    // not read as absent, for the same reason a malformed row above must throw rather than drop.
    it('getPolicy throws on a stored empty string rather than reading it as absent', async () => {
      const adapter = new IamRedisAdapter<A, R, Ro, S>({ client: redis })
      await redis.hset('policies', 'empty', '')
      await expect(adapter.getPolicy('empty')).rejects.toThrow('IAM_UNREADABLE_POLICY')
    })

    it('getRole throws on a stored empty string rather than reading it as absent', async () => {
      const adapter = new IamRedisAdapter<A, R, Ro, S>({ client: redis })
      await redis.hset('roles', 'empty', '')
      await expect(adapter.getRole('empty')).rejects.toThrow('IAM_UNREADABLE_ROLE')
    })

    // SECURITY: reads go by hash field and the engine by id. A role block copied under a new field that kept the id it
    // was copied with stood in for that role, and its holders got the copy's permissions.
    it('listRoles and getRole refuse a role kept under a field that is not its id', async () => {
      const errors: Array<{ msg: string; rowId: string }> = []
      const adapter = new IamRedisAdapter<A, R, Ro, S>({
        client: redis,
        onPolicyError: (err, ctx) => errors.push({ msg: err.message, rowId: ctx.rowId }),
      })
      const viewer = { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }
      await redis.hset('roles', 'viewer', JSON.stringify(viewer))
      // The viewer block, made into an editor under a new field, with the id it was copied with.
      const copy = { ...viewer, name: 'Editor', permissions: [{ action: 'write', resource: 'post' }] }
      await redis.hset('roles', 'editor', JSON.stringify(copy))
      const detail = 'its id "viewer" is not the field it is stored under'

      await expect(adapter.listRoles()).rejects.toMatchObject({
        code: 'IAM_UNREADABLE_ROLE',
        meta: { adapter: 'redis', detail, roleId: 'editor' },
      })
      await expect(adapter.getRole('editor')).rejects.toThrow('IAM_UNREADABLE_ROLE')
      expect(await adapter.getRole('viewer')).toEqual(viewer)
      expect(errors).toEqual([
        { msg: `Invalid role "editor": ${detail}`, rowId: 'editor' },
        { msg: `Invalid role "editor": ${detail}`, rowId: 'editor' },
      ])
    })

    it('listPolicies and getPolicy refuse a policy kept under a field that is not its id', async () => {
      const errors: Array<{ msg: string; rowId: string }> = []
      const adapter = new IamRedisAdapter<A, R, Ro, S>({
        client: redis,
        onPolicyError: (err, ctx) => errors.push({ msg: err.message, rowId: ctx.rowId }),
      })
      // A copy that kept the id of the policy it came from, which then goes on deciding once that one is deleted.
      const copy = { algorithm: 'deny-overrides', id: 'guard', name: 'Copy', rules: [] }
      await redis.hset('policies', 'audit', JSON.stringify(copy))
      const detail = 'its id "guard" is not the field it is stored under'

      await expect(adapter.listPolicies()).rejects.toMatchObject({
        code: 'IAM_UNREADABLE_POLICY',
        meta: { adapter: 'redis', detail, policyId: 'audit' },
      })
      await expect(adapter.getPolicy('audit')).rejects.toThrow('IAM_UNREADABLE_POLICY')
      expect(errors.map(({ rowId }) => rowId)).toEqual(['audit', 'audit'])
      expect(errors[0]?.msg).toBe(`Invalid policy "audit": ${detail}`)
    })

    // `deleteRole` removes the role first, so a sweep that stopped at such a row would leave orphan grants and edges.
    it('deleteRole still strips its edge from a role kept under a field that is not its id', async () => {
      await redis.hset('roles', 'viewer', JSON.stringify({ id: 'viewer', name: 'Viewer', permissions: [] }))
      const copy = { id: 'editor', inherits: ['viewer'], name: 'Copy', permissions: [] }
      await redis.hset('roles', 'copy', JSON.stringify(copy))
      await adapter.deleteRole('viewer')
      expect(JSON.parse((await redis.hget('roles', 'copy')) ?? '{}').inherits ?? []).toEqual([])
    })

    it('getSubjectAttributes throws on a stored empty string rather than reading it as {}', async () => {
      const adapter = new IamRedisAdapter<A, R, Ro, S>({ client: redis })
      await redis.set('attrs:user-1', '')
      await expect(adapter.getSubjectAttributes('user-1')).rejects.toMatchObject({ code: 'IAM_ATTRIBUTES_CORRUPT' })
    })
  })

  // Redis keeps a hash field and a set member as UTF-8, where a lone surrogate becomes U+FFFD, and a JSON value as it
  // is, since `JSON.stringify` writes the surrogate as an escape. So a role row keeps the surrogate while its grants come
  // back with U+FFFD, and a deny that names the role reaches none of its holders. 6.0.0 saved such text.
  describe('text that is not well-formed', () => {
    const POST = { attributes: {}, type: 'post' as const }
    const member: AccessControl.IRole<A, R, Ro, S> = {
      id: 'member' as Ro,
      name: 'Member',
      permissions: [{ action: 'read', resource: 'post' }],
    }
    const lone: AccessControl.IRole<A, R, Ro, S> = {
      id: 'r\uD800' as Ro,
      name: 'Lone',
      permissions: [{ action: 'write', resource: 'post' }],
    }
    const lonePolicy: AccessControl.IPolicy<A, R, Ro> = {
      algorithm: 'deny-overrides',
      id: 'p\uD800',
      name: 'Lone',
      rules: [],
      version: 1,
    }
    const denyRead: AccessControl.IRule<A, R> = {
      actions: ['read'],
      conditions: { all: [] },
      effect: 'deny',
      id: 'deny',
      priority: 1,
      resources: ['post'],
    }
    const denyFor = (extra: Partial<AccessControl.IPolicy<A, R, Ro>>): AccessControl.IPolicy<A, R, Ro> => ({
      algorithm: 'deny-overrides',
      id: 'no-lone',
      name: 'No lone',
      rules: [denyRead],
      version: 1,
      ...extra,
    })

    /** A store as 6.0.0 wrote it, through a client that keeps fields and members as UTF-8. `member` is always there. */
    async function stored(
      rows: { roles?: AccessControl.IRole<A, R, Ro, S>[]; policies?: AccessControl.IPolicy<A, R, Ro>[] },
      grants: string[],
    ): Promise<Utf8FakeRedis> {
      const client = new Utf8FakeRedis()
      for (const role of [member, ...(rows.roles ?? [])]) await client.hset('roles', role.id, JSON.stringify(role))
      for (const policy of rows.policies ?? []) await client.hset('policies', policy.id, JSON.stringify(policy))
      await client.sadd('assignments:alice', ...grants)
      return client
    }

    async function engineOn(client: Utf8FakeRedis) {
      const { IamEngine } = await import('../../../core/engine')
      const errors: unknown[] = []
      const reported: string[] = []
      const adapter = new IamRedisAdapter<A, R, Ro, S>({ client, onPolicyError: (err) => reported.push(err.message) })
      const engine = new IamEngine<A, R, Ro, S>({
        adapter,
        cacheTTL: 0,
        hooks: {
          onError: (err) => {
            errors.push(err)
          },
        },
        mode: 'production',
      })
      return { adapter, engine, errors, reported }
    }

    // The reviewer's case. alice holds the role through a grant 6.0.0 wrote, `member` allows the read, and a policy
    // denies it for the role. The grant reads back as `r\uFFFD`, so the deny matched nobody and the read went through.
    it('a deny on a role 6.0.0 saved that way reaches its holder: every check denies, and onError names the row', async () => {
      const client = await stored({ policies: [denyFor({ targets: { roles: [lone.id] } })], roles: [lone] }, [
        `${lone.id}\0`,
        'member\0',
      ])
      expect([...(client.rawSet('assignments:alice') ?? [])]).toEqual(['r\uFFFD\0', 'member\0'])
      const { engine, errors, reported } = await engineOn(client)
      expect(await engine.can('alice', 'read', POST)).toBe(false)
      expect(errors).toEqual([
        expect.objectContaining({ code: 'IAM_UNREADABLE_ROLE', meta: expect.objectContaining({ roleId: 'r\uFFFD' }) }),
      ])
      expect(reported).toEqual([
        expect.stringMatching(/its id "r\\ud800" is not well-formed text.*save the row again under a well-formed id/),
      ])
    })

    it.each([
      ['in its targets', denyFor({ targets: { roles: [lone.id] } }), 'targets.roles[0]'],
      [
        'in a condition',
        denyFor({
          rules: [
            { ...denyRead, conditions: { all: [{ field: 'subject.roles', operator: 'contains', value: lone.id }] } },
          ],
        }),
        'rules[0].conditions.all[0].value',
      ],
    ])('a policy that names such a role %s is refused, though no row holds the role', async (_where, policy, path) => {
      const client = await stored({ policies: [policy] }, [`${lone.id}\0`, 'member\0'])
      const { adapter, engine, errors } = await engineOn(client)
      await expect(adapter.listPolicies()).rejects.toMatchObject({
        code: 'IAM_UNREADABLE_POLICY',
        meta: {
          detail: expect.stringContaining(`${path} is "r\\ud800", which is not well-formed text`),
          policyId: 'no-lone',
        },
      })
      expect(await engine.can('alice', 'read', POST)).toBe(false)
      expect(errors).toEqual([expect.objectContaining({ code: 'IAM_UNREADABLE_POLICY' })])
    })

    it.each([
      ['role', 'IAM_UNREADABLE_ROLE', { roleId: 'r\uFFFD' }],
      ['policy', 'IAM_UNREADABLE_POLICY', { policyId: 'p\uFFFD' }],
    ] as const)(
      'a %s 6.0.0 saved under such an id is refused, and the error says what to do',
      async (kind, code, meta) => {
        const client = await stored(kind === 'role' ? { roles: [lone] } : { policies: [lonePolicy] }, ['member\0'])
        const { adapter, engine, reported } = await engineOn(client)
        await expect(kind === 'role' ? adapter.listRoles() : adapter.listPolicies()).rejects.toMatchObject({
          code,
          meta,
        })
        expect(reported).toEqual([
          expect.stringMatching(
            /is not well-formed text.*save the row again under a well-formed id, and delete this one/,
          ),
        ])
        expect(await engine.can('alice', 'read', POST)).toBe(false)
      },
    )

    it('a row under a field its id does not make is still refused, surrogate or not', async () => {
      const client = new Utf8FakeRedis()
      // A copy of the lone-surrogate role under another field, and a row whose id makes another U+FFFD field.
      await client.hset('roles', 'other', JSON.stringify(lone))
      const roles = new IamRedisAdapter<A, R, Ro, S>({ client, onPolicyError: () => {} })
      await expect(roles.listRoles()).rejects.toMatchObject({ code: 'IAM_UNREADABLE_ROLE', meta: { roleId: 'other' } })
      const other = new Utf8FakeRedis()
      await other.hset('policies', 'q\uFFFD', JSON.stringify(lonePolicy))
      const policies = new IamRedisAdapter<A, R, Ro, S>({ client: other, onPolicyError: () => {} })
      await expect(policies.listPolicies()).rejects.toMatchObject({
        code: 'IAM_UNREADABLE_POLICY',
        meta: { policyId: 'q\uFFFD' },
      })
    })

    // A grant can always be taken away, even one that can no longer be made.
    it('a revoke or a delete with such an id still takes its grants away', async () => {
      const child = { ...member, id: 'child' as Ro, inherits: [lone.id] }
      const client = await stored({ roles: [lone, child] }, [`${lone.id}\0`, `${lone.id}\0org-1`, 'member\0'])
      await client.sadd('assignments:bob', `${lone.id}\0`)
      const { adapter } = await engineOn(client)
      await adapter.revokeRole('alice', lone.id, 'org-1')
      expect([...(client.rawSet('assignments:alice') ?? [])].sort()).toEqual(['member\0', 'r\uFFFD\0'])
      await adapter.revokeRole('alice', lone.id)
      expect([...(client.rawSet('assignments:alice') ?? [])]).toEqual(['member\0'])
      await adapter.deleteRole(lone.id)
      expect(client.rawSet('assignments:bob')?.size ?? 0).toBe(0)
      expect([...(client.rawHash('roles')?.keys() ?? [])].sort()).toEqual(['child', 'member'])
      expect(JSON.parse(client.rawHash('roles')?.get('child') ?? '{}').inherits ?? []).toEqual([])
    })

    it('assignRole refuses such a role or scope, which would land on another, and stores nothing', async () => {
      const client = new Utf8FakeRedis()
      const adapter = new IamRedisAdapter<A, R, Ro, S>({ client })
      // A well-formed role whose id is what Redis makes of the other.
      await adapter.saveRole({ ...member, id: 'r\uFFFD' as Ro })
      await adapter.saveRole(member)
      await expect(adapter.assignRole('alice', lone.id)).rejects.toMatchObject({
        code: 'IAM_REDIS_ASSIGNMENT_ENCODING_INVALID',
        meta: { field: 'role' },
      })
      await expect(adapter.assignRole('alice', member.id, 'org\uDFFF' as S)).rejects.toMatchObject({
        code: 'IAM_REDIS_ASSIGNMENT_ENCODING_INVALID',
        meta: { field: 'scope' },
      })
      expect(client.rawSet('assignments:alice')?.size ?? 0).toBe(0)
    })

    it('saveRole and savePolicy refuse text that is not well-formed, and store nothing', async () => {
      const client = new Utf8FakeRedis()
      const store = new IamRedisAdapter<A, R, Ro, S>({ client })
      for (const [save, path] of [
        [() => store.saveRole({ ...lone, id: 'r\uD800' as Ro }), 'id'],
        [() => store.saveRole({ ...lone, id: 'r\uDC00x' as Ro }), 'id'],
        [() => store.savePolicy({ ...lonePolicy, id: 'p\uDBFF' }), 'id'],
        [() => store.saveRole({ ...member, inherits: [lone.id] }), 'inherits[0]'],
        [() => store.saveRole({ ...member, scope: 'org\uD800' as S }), 'scope'],
        [
          () =>
            store.saveRole({ ...member, permissions: [{ action: 'read', resource: 'post', scope: 'org\uDBFF' as S }] }),
          'permissions[0].scope',
        ],
        [() => store.savePolicy(denyFor({ targets: { roles: [lone.id] } })), 'targets.roles[0]'],
      ] as const) {
        const err = await save().then(
          () => undefined,
          (e: unknown) => e,
        )
        expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') && err.meta.issues).toEqual([
          expect.stringMatching(new RegExp(`^INVALID_TYPE at "${path.replace(/[[\]]/g, '\\$&')}": "`)),
        ])
      }
      expect([client.rawHash('roles')?.size ?? 0, client.rawHash('policies')?.size ?? 0]).toEqual([0, 0])
      // A surrogate pair is well-formed, and keeps its field.
      await store.saveRole({ ...lone, id: 'r\uD83D\uDE00' as Ro })
      expect((await store.listRoles()).map((role) => role.id)).toEqual(['r\uD83D\uDE00'])
    })

    // 6.0.0 wrote such text where nothing compares it, such as a name cut inside an emoji. Refusing it on a read gains
    // nothing and makes every check deny, so such a row is read as it was. A write refuses it, as every adapter does.
    const cut = 'Owned by the team \uD83D'
    const cutRole: AccessControl.IRole<A, R, Ro, S> = {
      ...member,
      description: cut,
      id: 'editor' as Ro,
      metadata: { 'k\uD800': cut },
      name: 'Editor \uD83D',
      permissions: [{ action: 'read', resource: 'post' }],
    }
    const cutPolicy = denyFor({
      description: cut,
      id: 'cut',
      name: 'Cut \uD83D',
      rules: [{ ...denyRead, description: cut, id: 'r\uD800', metadata: { note: cut }, resources: ['comment' as R] }],
    })

    it('a row 6.0.0 saved with such text only in a name, a description or metadata is read, and its holder is allowed', async () => {
      const client = await stored({ policies: [cutPolicy], roles: [cutRole] }, ['editor\0'])
      const { adapter, engine, errors, reported } = await engineOn(client)
      expect((await adapter.listRoles()).find((role) => role.id === 'editor')?.name).toBe('Editor \uD83D')
      expect((await adapter.getPolicy('cut'))?.description).toBe(cut)
      expect(await engine.can('alice', 'read', POST)).toBe(true)
      expect([errors, reported]).toEqual([[], []])
    })

    // SECURITY: Redis keeps such text as JSON, which a SQL store refuses, so a snapshot taken from Redis stopped an import
    // into one halfway. Every adapter refuses the row whole.
    it('saveRole and savePolicy refuse such text where nothing compares it too, and write nothing', async () => {
      const client = new Utf8FakeRedis()
      const store = new IamRedisAdapter<A, R, Ro, S>({ client })
      await expect(
        store.saveRole({ ...member, permissions: [{ action: 'read\uDC00' as A, resource: 'post' }] }),
      ).rejects.toMatchObject({ code: 'IAM_VALIDATION_FAILED' })
      await expect(store.saveRole(cutRole)).rejects.toMatchObject({ code: 'IAM_VALIDATION_FAILED' })
      await expect(store.savePolicy(cutPolicy)).rejects.toMatchObject({ code: 'IAM_VALIDATION_FAILED' })
      expect([client.rawHash('roles')?.size ?? 0, client.rawHash('policies')?.size ?? 0]).toEqual([0, 0])
    })

    it.each([
      ['its scope', { ...member, scope: 'org\uD800' as S }, 'scope'],
      [
        "a permission's scope",
        { ...member, permissions: [{ action: 'read', resource: 'post', scope: 'org\uD800' as S }] },
        'permissions[0].scope',
      ],
      [
        "a permission's condition",
        {
          ...member,
          permissions: [
            {
              action: 'read',
              conditions: { all: [{ field: 'scope', operator: 'eq', value: 'org\uD800' }] },
              resource: 'post',
            },
          ],
        },
        'permissions[0].conditions.all[0].value',
      ],
    ] as const)('a role 6.0.0 saved with such text in %s is refused, and says where', async (_where, role, path) => {
      const client = new Utf8FakeRedis()
      await client.hset('roles', role.id, JSON.stringify(role))
      const store = new IamRedisAdapter<A, R, Ro, S>({ client, onPolicyError: () => {} })
      await expect(store.listRoles()).rejects.toMatchObject({
        code: 'IAM_UNREADABLE_ROLE',
        meta: {
          detail: expect.stringContaining(`${path} is "org\\ud800", which is not well-formed text`),
          roleId: 'member',
        },
      })
    })

    // A field is kept as UTF-8, so `r\uD800` reaches the field of the well-formed `r\uFFFD`, which it does not name.
    it('getRole and getPolicy with such an id answer null when they reach a well-formed row of the U+FFFD form', async () => {
      const client = new Utf8FakeRedis()
      const reported: string[] = []
      const store = new IamRedisAdapter<A, R, Ro, S>({ client, onPolicyError: (err) => reported.push(err.message) })
      await store.saveRole({ ...member, id: 'r\uFFFD' as Ro })
      await store.savePolicy({ ...lonePolicy, id: 'p\uFFFD' })
      expect(await store.getRole('r\uD800' as Ro)).toBeNull()
      expect(await store.getPolicy('p\uDBFF')).toBeNull()
      expect(reported).toEqual([])
      expect([(await store.getRole('r\uFFFD' as Ro))?.id, (await store.getPolicy('p\uFFFD'))?.id]).toEqual([
        'r\uFFFD',
        'p\uFFFD',
      ])
    })

    it('getRole with such an id still refuses the row 6.0.0 saved under it', async () => {
      const client = await stored({ roles: [lone] }, [])
      const { adapter } = await engineOn(client)
      await expect(adapter.getRole(lone.id)).rejects.toMatchObject({ code: 'IAM_UNREADABLE_ROLE' })
    })

    // A UI shows the role as Redis keeps its field, `r\uFFFD`, while its children name it as their JSON keeps it.
    it('deleteRole by the U+FFFD form takes the edge 6.0.0 wrote with the original id out of its children', async () => {
      const child = { ...member, id: 'child' as Ro, inherits: [lone.id, 'r\uDBFF', 'member'] }
      const client = await stored({ roles: [lone, child] }, [`${lone.id}\0`, 'member\0'])
      const { adapter, engine } = await engineOn(client)
      await expect(adapter.listRoles()).rejects.toMatchObject({ code: 'IAM_UNREADABLE_ROLE' })
      await engine.admin.deleteRole('r\uFFFD' as Ro)
      expect(JSON.parse(client.rawHash('roles')?.get('child') ?? '{}').inherits).toEqual(['member'])
      expect((await adapter.listRoles()).map((role) => role.id).sort()).toEqual(['child', 'member'])
      expect([...(client.rawSet('assignments:alice') ?? [])]).toEqual(['member\0'])
      expect(await engine.can('alice', 'read', POST)).toBe(true)
    })

    // `import` checks each row before it writes any. Redis refused such text only inside `savePolicy` and `saveRole`,
    // so a refused row stopped the import halfway: a wider allow written, and the deny after it not.
    describe('import', () => {
      const SECRET = { attributes: {}, type: 'secret' as R }
      const allowAll = denyFor({
        id: 'allow-all',
        rules: [{ ...denyRead, effect: 'allow', id: 'all', resources: ['*'] }],
      })
      const denySecret = denyFor({ id: 'deny-secret', rules: [{ ...denyRead, resources: ['secret' as R] }] })
      const snapshot = (policies: AccessControl.IPolicy<A, R, Ro>[], roles: AccessControl.IRole<A, R, Ro, S>[]) =>
        ({ exportedAt: '', policies, roles, schemaVersion: 1 }) as const
      const raw = (client: Utf8FakeRedis) => [
        [...(client.rawHash('policies')?.entries() ?? [])],
        [...(client.rawHash('roles')?.entries() ?? [])],
      ]

      it.each(['merge', 'replace'] as const)(
        'in %s mode refuses a policy whose description is cut inside an emoji, and writes nothing',
        async (mode) => {
          const kept = denyFor({ id: 'kept', rules: [{ ...denyRead, resources: ['secret' as R] }] })
          const client = await stored({ policies: [kept] }, ['member\0'])
          const { engine } = await engineOn(client)
          const before = raw(client)
          const refused = await engine.admin
            .import(snapshot([allowAll, { ...lonePolicy, description: cut, id: 'cut' }, denySecret], [member]), {
              mode,
            })
            .then(
              () => undefined,
              (err: unknown) => err,
            )
          expect(refused).toMatchObject({ code: 'IAM_VALIDATION_FAILED' })
          expect(raw(client)).toEqual(before)
          expect(await engine.can('alice', 'read', SECRET)).toBe(false)
        },
      )

      it.each([
        ['merge', 'policy'],
        ['replace', 'policy'],
        ['merge', 'role'],
        ['replace', 'role'],
      ] as const)(
        'in %s mode refuses a middle %s with such text where it is compared, and writes nothing',
        async (mode, kind) => {
          const kept = denyFor({ id: 'kept', rules: [{ ...denyRead, resources: ['secret' as R] }] })
          const client = await stored({ policies: [kept] }, ['member\0'])
          const { engine } = await engineOn(client)
          const before = raw(client)
          const middlePolicy = denyFor({ id: 'middle', targets: { roles: [lone.id] } })
          const middleRole = { ...member, id: 'middle' as Ro, inherits: [lone.id] }
          const refused = await engine.admin
            .import(
              kind === 'policy'
                ? snapshot([allowAll, middlePolicy, denySecret], [member])
                : snapshot([allowAll, denySecret], [member, middleRole, { ...member, id: 'last' as Ro }]),
              { mode },
            )
            .then(
              () => undefined,
              (err: unknown) => err,
            )
          expect(hasIamErrorCode(refused, 'IAM_VALIDATION_FAILED')).toBe(true)
          expect(raw(client)).toEqual(before)
          expect(await engine.can('alice', 'read', SECRET)).toBe(false)
        },
      )
    })

    // A subject id is part of the keys of its grants and attributes, which Redis keeps as UTF-8 too. So `x\uD800`,
    // `x\uDBFF` and the well-formed `x\uFFFD` shared one key, and each read the roles and attributes of the others.
    describe('a subject id', () => {
      const admin = {
        ...member,
        id: 'admin' as Ro,
        permissions: [{ action: 'read' as const, resource: 'post' as const }],
      }

      /** `x\uFFFD`, a well-formed id, holds `admin` and has attributes. */
      async function storedForX(): Promise<Utf8FakeRedis> {
        const client = await stored({ roles: [admin] }, ['member\0'])
        await client.sadd('assignments:x\uFFFD', 'admin\0', 'admin\0org-1')
        await client.set('attrs:x\uFFFD', JSON.stringify({ tier: 'gold' }))
        return client
      }

      it('that is not well-formed does not read the roles or attributes kept for another', async () => {
        const client = await storedForX()
        const { adapter, engine, errors } = await engineOn(client)
        for (const id of ['x\uD800', 'x\uDBFF']) {
          for (const read of [
            () => adapter.getSubjectRoles(id),
            () => adapter.getSubjectScopedRoles(id),
            () => adapter.getSubjectAttributes(id),
          ]) {
            const err = await read().then(
              () => undefined,
              (e: unknown) => e,
            )
            expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') && err.meta.issues).toEqual([
              expect.stringMatching(/^INVALID_TYPE at "subjectId": "subjectId" must be well-formed text/),
            ])
          }
          expect(await engine.can(id, 'read', POST)).toBe(false)
        }
        expect(errors).toEqual([
          expect.objectContaining({ code: 'IAM_VALIDATION_FAILED' }),
          expect.objectContaining({ code: 'IAM_VALIDATION_FAILED' }),
        ])
        // The id the key belongs to reads it as before.
        expect(await adapter.getSubjectRoles('x\uFFFD')).toEqual(['admin'])
        expect(await adapter.getSubjectAttributes('x\uFFFD')).toEqual({ tier: 'gold' })
        expect(await engine.can('x\uFFFD', 'read', POST)).toBe(true)
      })

      it('that is not well-formed is refused by assignRole and setSubjectAttributes, and nothing is stored', async () => {
        const client = await storedForX()
        const { adapter } = await engineOn(client)
        for (const write of [
          () => adapter.assignRole('y\uD800', member.id),
          () => adapter.setSubjectAttributes('y\uD800', { tier: 'gold' }),
        ]) {
          await expect(write()).rejects.toMatchObject({ code: 'IAM_VALIDATION_FAILED' })
        }
        expect([client.rawSet('assignments:y\uFFFD')?.size ?? 0, await client.get('attrs:y\uFFFD')]).toEqual([0, null])
      })

      // A grant 6.0.0 made under such an id must still be removable.
      it('that is not well-formed still has its grants taken away by revokeRole', async () => {
        const client = await storedForX()
        const { adapter } = await engineOn(client)
        await adapter.revokeRole('x\uD800', admin.id, 'org-1')
        expect([...(client.rawSet('assignments:x\uFFFD') ?? [])]).toEqual(['admin\0'])
        await adapter.revokeRole('x\uDBFF', admin.id)
        expect(client.rawSet('assignments:x\uFFFD')?.size ?? 0).toBe(0)
      })
    })
  })

  describe('NUL byte guard on role/scope', () => {
    // `\0` separates role from scope, so a NUL passed in through `as TRole` must throw.
    it('assignRole rejects roleId containing NUL', async () => {
      const adapter = new IamRedisAdapter<A, R, Ro, S>({ client: new AuthFakeRedis() })
      const err = await adapter.assignRole('user-1', 'view\0er' as Ro).then(
        () => {
          throw new Error('expected assignRole() to throw')
        },
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_REDIS_ASSIGNMENT_ENCODING_INVALID')).toBe(true)
    })

    it('assignRole rejects scope containing NUL', async () => {
      const adapter = new IamRedisAdapter<A, R, Ro, S>({ client: new AuthFakeRedis() })
      const err = await adapter.assignRole('user-1', 'viewer' as Ro, 'org\0-1' as S).then(
        () => {
          throw new Error('expected assignRole() to throw')
        },
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_REDIS_ASSIGNMENT_ENCODING_INVALID')).toBe(true)
    })
  })

  describe('assignment separator is NUL, not space', () => {
    // Role and scope ids may contain spaces, so only a NUL separator decodes unambiguously.
    it('encodes role+scope with a NUL separator byte (not space)', async () => {
      const r = new AuthFakeRedis()
      const adapter = new IamRedisAdapter<A, R, Ro, S>({ client: r })
      await adapter.saveRole({ id: 'editor' as Ro, name: 'Editor', permissions: [] })
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      const set = r.rawSet('assignments:user-1')
      expect(set).toBeDefined()
      const [member] = Array.from(set!)
      expect(member).toBeDefined()
      // A literal NUL byte, not a space.
      expect(member!.includes('\0')).toBe(true)
      expect(member).toBe(`editor\0org-1`)
    })

    it('round-trips a role and scope that both contain spaces', async () => {
      // With a space separator this would decode as role `role`, scope `with space scope:with:colons`.
      const r = new AuthFakeRedis()
      const adapter = new IamRedisAdapter<string, string, string, string>({ client: r })
      await adapter.saveRole({ id: 'role with space', name: 'Spaced', permissions: [] })
      await adapter.assignRole('user-1', 'role with space', 'scope:with:colons')
      const scoped = await adapter.getSubjectScopedRoles('user-1')
      expect(scoped).toEqual([{ role: 'role with space', scope: 'scope:with:colons' }])
    })

    it('a value containing only a space round-trips correctly', async () => {
      const r = new AuthFakeRedis()
      const adapter = new IamRedisAdapter<string, string, string, string>({ client: r })
      await adapter.saveRole({ id: 'admin user', name: 'Admin', permissions: [] })
      await adapter.assignRole('user-1', 'admin user')
      expect(await adapter.getSubjectRoles('user-1')).toEqual(['admin user'])
    })

    it('rejects an assignment where roleId contains a literal NUL', async () => {
      const adapter = new IamRedisAdapter<string, string, string, string>({ client: new AuthFakeRedis() })
      const err = await adapter.assignRole('user-1', 'evil\0role').then(
        () => {
          throw new Error('expected assignRole() to throw')
        },
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_REDIS_ASSIGNMENT_ENCODING_INVALID')).toBe(true)
    })

    it('migrates legacy space-separated entries on first read', async () => {
      // A member in the legacy space-separated form.
      const r = new AuthFakeRedis()
      await r.sadd('assignments:user-1', 'editor org-1')
      const adapter = new IamRedisAdapter<A, R, Ro, S>({ client: r, migrateLegacyAssignments: true })

      // The read decodes it...
      const scoped = await adapter.getSubjectScopedRoles('user-1')
      expect(scoped).toEqual([{ role: 'editor', scope: 'org-1' }])

      // ...and the migration replaces it with the NUL form.
      const members = Array.from(r.rawSet('assignments:user-1') ?? [])
      expect(members).toContain('editor\0org-1')
      expect(members).not.toContain('editor org-1')
    })
  })

  describe('migrate-vs-revoke serialisation', () => {
    it('uses Lua EVAL when client supports it (DEBT-10)', async () => {
      // With `client.eval` present, the migration must take the Lua path.
      const r = new AuthFakeRedis()
      await r.sadd('assignments:user-1', 'editor org-1')
      const evalCalls: Array<[string, number, string[]]> = []
      const clientWithEval = {
        ...r,
        get: r.get.bind(r),
        set: r.set.bind(r),
        del: r.del.bind(r),
        hset: r.hset.bind(r),
        hget: r.hget.bind(r),
        hdel: r.hdel.bind(r),
        hkeys: r.hkeys.bind(r),
        hvals: r.hvals.bind(r),
        hgetall: r.hgetall.bind(r),
        sadd: r.sadd.bind(r),
        srem: r.srem.bind(r),
        smembers: r.smembers.bind(r),
        async eval(script: string, numkeys: number, ...keysAndArgs: string[]): Promise<unknown> {
          evalCalls.push([script, numkeys, keysAndArgs])
          // Simulate Lua execution: read ARGV pairs, SREM legacy, SADD migrated when it was there.
          const key = keysAndArgs[0]!
          for (let i = 1; i < keysAndArgs.length; i += 2) {
            if ((await r.srem(key, keysAndArgs[i + 1]!)) === 1) await r.sadd(key, keysAndArgs[i]!)
          }
          return 'OK'
        },
      }
      const adapter = new IamRedisAdapter<A, R, Ro, S>({
        client: clientWithEval,
        migrateLegacyAssignments: true,
      })
      await adapter.getSubjectScopedRoles('user-1')
      expect(evalCalls).toHaveLength(1)
      expect(evalCalls[0]?.[1]).toBe(1)
      expect(evalCalls[0]?.[2][0]).toBe('assignments:user-1')
    })

    it('concurrent migration + revoke leaves no resurrected assignment', async () => {
      // Seed a legacy entry that migration would re-encode.
      const r = new AuthFakeRedis()
      await r.sadd('assignments:user-1', 'editor org-1')
      const adapter = new IamRedisAdapter<A, R, Ro, S>({ client: r, migrateLegacyAssignments: true })

      // Fired together: without per-key serialisation the migration's SADD could land after the revoke's SREM.
      const migration = adapter.getSubjectScopedRoles('user-1')
      const revoke = adapter.revokeRole('user-1', 'editor' as Ro, 'org-1')
      await Promise.all([migration, revoke])

      const members = Array.from(r.rawSet('assignments:user-1') ?? [])
      expect(members).not.toContain('editor\0org-1')
      expect(members).not.toContain('editor org-1')
    })

    it('revoke with scope clears both encodings in one call', async () => {
      // One member in each encoding for the same grant; a scoped revoke must remove both.
      const r = new AuthFakeRedis()
      await r.sadd('assignments:user-1', 'editor org-1', 'editor\0org-1')
      const adapter = new IamRedisAdapter<A, R, Ro, S>({ client: r })

      await adapter.revokeRole('user-1', 'editor' as Ro, 'org-1')

      const members = Array.from(r.rawSet('assignments:user-1') ?? [])
      expect(members).toHaveLength(0)
    })
  })
})

describe('deleteRole reaches the grants', () => {
  it('sweeps every subject, scoped grants included', async () => {
    const r = new AuthFakeRedis()
    const adapter = new IamRedisAdapter<A, R, Ro, S>({ client: r, keyPrefix: 'iam:' })
    await adapter.saveRole({ id: 'editor', name: 'E', permissions: [] })
    await adapter.saveRole({ id: 'viewer', name: 'V', permissions: [] })
    await adapter.assignRole('user-1', 'editor' as Ro)
    await adapter.assignRole('user-1', 'viewer' as Ro)
    await adapter.assignRole('user-2', 'editor' as Ro, 'org-1' as S)

    await adapter.deleteRole('editor')

    expect(await adapter.getSubjectRoles('user-1')).toEqual(['viewer'])
    expect(await adapter.getSubjectScopedRoles('user-2')).toEqual([])
  })

  it('stays inside its own keyPrefix', async () => {
    const r = new AuthFakeRedis()
    const mine = new IamRedisAdapter<A, R, Ro, S>({ client: r, keyPrefix: 'mine:' })
    const theirs = new IamRedisAdapter<A, R, Ro, S>({ client: r, keyPrefix: 'theirs:' })
    for (const a of [mine, theirs]) {
      await a.saveRole({ id: 'editor', name: 'E', permissions: [] })
      await a.assignRole('user-1', 'editor' as Ro)
    }

    await mine.deleteRole('editor')

    expect(await mine.getSubjectRoles('user-1')).toEqual([])
    expect(await theirs.getSubjectRoles('user-1')).toEqual(['editor'])
  })

  // Unescaped, `app[1]:` is a glob class that misses its own keys and matches `app1:`. Both halves are asserted.
  it('treats a key prefix containing glob metacharacters as literal text', async () => {
    const r = new AuthFakeRedis()
    const bracketed = new IamRedisAdapter<A, R, Ro, S>({ client: r, keyPrefix: 'app[1]:' })
    const neighbour = new IamRedisAdapter<A, R, Ro, S>({ client: r, keyPrefix: 'app1:' })
    for (const a of [bracketed, neighbour]) {
      await a.saveRole({ id: 'editor', name: 'E', permissions: [] })
      await a.assignRole('user-1', 'editor' as Ro)
    }

    await bracketed.deleteRole('editor')

    expect(await bracketed.getSubjectRoles('user-1')).toEqual([])
    expect(await neighbour.getSubjectRoles('user-1')).toEqual(['editor'])
  })

  it('reports the grants it could not reach when the client has no `keys`', async () => {
    const r = new AuthFakeRedis()
    // The minimal `ILike` with no `keys`: the role still goes, and the unreachable grants are reported.
    const blind = {
      get: r.get.bind(r),
      set: r.set.bind(r),
      del: r.del.bind(r),
      hset: r.hset.bind(r),
      hget: r.hget.bind(r),
      hdel: r.hdel.bind(r),
      hkeys: r.hkeys.bind(r),
      hvals: r.hvals.bind(r),
      hgetall: r.hgetall.bind(r),
      sadd: r.sadd.bind(r),
      srem: r.srem.bind(r),
      smembers: r.smembers.bind(r),
    }
    const seen: Array<{ rowId: string; message: string }> = []
    const adapter = new IamRedisAdapter<A, R, Ro, S>({
      client: blind,
      onPolicyError: (err, ctx) => seen.push({ message: err.message, rowId: ctx.rowId }),
    })
    await adapter.saveRole({ id: 'editor', name: 'E', permissions: [] })
    await adapter.assignRole('user-1', 'editor' as Ro)

    await adapter.deleteRole('editor')

    expect(await adapter.getRole('editor')).toBeNull()
    expect(seen).toHaveLength(1)
    expect(seen[0]?.rowId).toBe('roles:editor')
    expect(seen[0]?.message).toMatch(/grants were not/)
  })
})

// SECURITY: `assignRole` found the role, then added the grant in another command. A `deleteRole` in between removed the
// role and swept its grants before that grant was there, so it outlived the role, and whoever created the id again gave
// it back.
describe('a grant added while its role is deleted does not outlive the role', () => {
  /** A client whose first lookup of `editor` answers, and then lets `during` run before the adapter goes on. */
  function racing(during: (adapter: IamRedisAdapter<A, R, Ro, S>) => Promise<void>) {
    const r = new AuthFakeRedis()
    const adapter = new IamRedisAdapter<A, R, Ro, S>({ client: r })
    const hget = r.hget.bind(r)
    let fired = false
    r.hget = async (key: string, field: string) => {
      const answer = await hget(key, field)
      if (!fired && field === 'editor') {
        fired = true
        await during(adapter)
      }
      return answer
    }
    return { adapter, r }
  }

  it('refuses the grant when the role went between the lookup and the add, and keeps none', async () => {
    const { adapter } = racing((a) => a.deleteRole('editor'))
    await adapter.saveRole({ id: 'editor', name: 'E', permissions: [] })

    let refused: unknown
    try {
      await adapter.assignRole('mallory', 'editor' as Ro)
    } catch (err) {
      refused = err
    }
    expect(hasIamErrorCode(refused, 'IAM_ROLE_NOT_FOUND')).toBe(true)
    expect(await adapter.getSubjectRoles('mallory')).toEqual([])

    // Someone creates the id again later; nobody gave it to mallory.
    await adapter.saveRole({ id: 'editor', name: 'E', permissions: [] })
    expect(await adapter.getSubjectRoles('mallory')).toEqual([])
  })

  it('takes back a scoped grant the same way', async () => {
    const { adapter } = racing((a) => a.deleteRole('editor'))
    await adapter.saveRole({ id: 'editor', name: 'E', permissions: [] })
    await expect(adapter.assignRole('mallory', 'editor' as Ro, 'org-1' as S)).rejects.toThrow('IAM_ROLE_NOT_FOUND')
    await adapter.saveRole({ id: 'editor', name: 'E', permissions: [] })
    expect(await adapter.getSubjectScopedRoles('mallory')).toEqual([])
  })

  it('control: a role deleted and created again before the add is held, as an assignment made after it would be', async () => {
    const { adapter } = racing(async (a) => {
      await a.deleteRole('editor')
      await a.saveRole({ id: 'editor', name: 'E', permissions: [] })
    })
    await adapter.saveRole({ id: 'editor', name: 'E', permissions: [] })
    await adapter.assignRole('mallory', 'editor' as Ro)
    expect(await adapter.getSubjectRoles('mallory')).toEqual(['editor'])
  })

  it('control: a grant that keeps its role is untouched', async () => {
    const { adapter } = racing(async () => undefined)
    await adapter.saveRole({ id: 'editor', name: 'E', permissions: [] })
    await adapter.assignRole('mallory', 'editor' as Ro)
    expect(await adapter.getSubjectRoles('mallory')).toEqual(['editor'])
  })
})

describe('iamRedisAdapter factory', () => {
  it('returns a working IamRedisAdapter over the supplied client', async () => {
    const adapter = iamRedisAdapter({ client: new AuthFakeRedis(), keyPrefix: 'iam:' })
    expect(adapter).toBeInstanceOf(IamRedisAdapter)
    await adapter.saveRole({ id: 'viewer', name: 'Viewer', permissions: [] })
    await adapter.assignRole('user-1', 'viewer')
    expect(await adapter.getSubjectRoles('user-1')).toEqual(['viewer'])
  })
})
