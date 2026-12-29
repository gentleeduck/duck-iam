import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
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
  /** Redis refuses a set command on a key that holds a string or a hash. */
  private assertSetOrNone(key: string): void {
    if (this.strings.has(key) || this.hashes.has(key)) {
      throw new Error('WRONGTYPE Operation against a key holding the wrong kind of value')
    }
  }
  async sadd(key: string, ...members: string[]): Promise<number> {
    this.assertSetOrNone(key)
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
    this.assertSetOrNone(key)
    const s = this.sets.get(key)
    if (!s) return 0
    let n = 0
    for (const m of members) if (s.delete(m)) n++
    return n
  }
  async smembers(key: string): Promise<string[]> {
    this.assertSetOrNone(key)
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
  /**
   * One `SCAN` page over every key in a fixed order. It looks at five keys at most, whatever `count` asks, so a sweep
   * that does not follow the cursor to `'0'` misses keys.
   */
  async scanPage(cursor: string, pattern: string, count: number): Promise<[string, string[]]> {
    const all = [...this.strings.keys(), ...this.hashes.keys(), ...this.sets.keys()].sort()
    const start = Number(cursor)
    const end = Math.min(start + Math.min(count, 5), all.length)
    const match = redisGlob(pattern)
    return [end === all.length ? '0' : String(end), all.slice(start, end).filter((k) => match.test(k))]
  }

  /** A copy of everything stored, as a replica holds it when its link to the master drops. */
  clone(): AuthFakeRedis {
    const copy = new AuthFakeRedis()
    for (const [k, v] of this.strings) copy.strings.set(k, v)
    for (const [k, h] of this.hashes) copy.hashes.set(k, new Map(h))
    for (const [k, s] of this.sets) copy.sets.set(k, new Set(s))
    return copy
  }

  // helpers for assertions
  rawHash(key: string): Map<string, string> | undefined {
    return this.hashes.get(key)
  }
  rawSet(key: string): Set<string> | undefined {
    return this.sets.get(key)
  }
}

/**
 * An ioredis `Redis` over `server`, keeping the two things ioredis does with its own `keyPrefix`: it goes in front of
 * every key a command takes, and not in front of a `KEYS` or `SCAN` pattern, which match and answer whole key names.
 */
class FakeIoredis implements IamRedis.ILike {
  readonly isCluster = false
  readonly options: { keyPrefix: string; host: string; port: number }
  /** The `KEYS` and `SCAN` calls, as sent. */
  readonly listed: string[] = []
  scanFails: Error | null = null

  constructor(
    readonly server: AuthFakeRedis,
    keyPrefix = '',
    port = 6379,
  ) {
    this.options = { host: '127.0.0.1', keyPrefix, port }
  }
  private k(key: string): string {
    return this.options.keyPrefix + key
  }
  get(key: string) {
    return this.server.get(this.k(key))
  }
  set(key: string, value: string) {
    return this.server.set(this.k(key), value)
  }
  del(...keys: string[]) {
    return this.server.del(...keys.map((key) => this.k(key)))
  }
  hset(key: string, field: string, value: string) {
    return this.server.hset(this.k(key), field, value)
  }
  hget(key: string, field: string) {
    return this.server.hget(this.k(key), field)
  }
  hdel(key: string, ...fields: string[]) {
    return this.server.hdel(this.k(key), ...fields)
  }
  hkeys(key: string) {
    return this.server.hkeys(this.k(key))
  }
  hvals(key: string) {
    return this.server.hvals(this.k(key))
  }
  hgetall(key: string) {
    return this.server.hgetall(this.k(key))
  }
  sadd(key: string, ...members: string[]) {
    return this.server.sadd(this.k(key), ...members)
  }
  srem(key: string, ...members: string[]) {
    return this.server.srem(this.k(key), ...members)
  }
  smembers(key: string) {
    return this.server.smembers(this.k(key))
  }
  keys(pattern: string) {
    this.listed.push(`KEYS ${pattern}`)
    return this.server.keys(pattern)
  }
  async scan(cursor: string, _match: 'MATCH', pattern: string, _count: 'COUNT', count: number) {
    this.listed.push(`SCAN ${cursor} MATCH ${pattern}`)
    if (this.scanFails) throw this.scanFails
    return this.server.scanPage(cursor, pattern, count)
  }
}

/** The Redis Cluster slot of `key`: CRC16 (XMODEM) of its bytes, mod 16384. No key here has a hash tag. */
function slotOf(key: string): number {
  let crc = 0
  for (const byte of new TextEncoder().encode(key)) {
    crc ^= byte << 8
    for (let bit = 0; bit < 8; bit++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff
  }
  return crc % 16384
}

/**
 * An ioredis `Cluster` of three masters, each holding a third of the 16384 slots. A command that takes a key goes to
 * the master of its slot, with the cluster's `keyPrefix` in front. `KEYS` and `SCAN` take no key and go to the first
 * master, as ioredis sends them to one. `nodes('master')` gives each master's own client, which carries
 * `redisOptions.keyPrefix` when that is how the prefix was set, and `slots` maps each slot to its master, as ioredis's do.
 * Each master has a replica. With `scaleReads` other than `'master'`, a read-only command goes to the replica, which
 * answers from an old copy while `lagReplicas()` holds it back, and `EVAL`, which is not read-only, goes to the master.
 */
/**
 * `EVAL` of one of the adapter's scripts on `KEYS[1]`, `k` on `server`, answered the way Lua answers it: `HGETALL` as a
 * flat list of fields and values.
 */
async function runScript(
  server: AuthFakeRedis,
  script: string,
  numkeys: number,
  k: string,
  args: string[],
): Promise<unknown> {
  // The inherits rewrite's compare-and-set: the field becomes ARGV[3] only while it holds ARGV[2], and the answer
  // is 1 when it did, else what it holds.
  if (numkeys === 1 && script.includes("redis.call('HSET', KEYS[1], ARGV[1], ARGV[3])")) {
    const [field, expected, next] = args as [string, string, string]
    const held = await server.hget(k, field)
    if (held !== expected) return held
    await server.hset(k, field, next)
    return 1
  }
  // The scope move: when one of ARGV[2..] is there, ARGV[1] is added and then the others taken away, and the answer
  // says whether it moved. A grant already where it moves stays as it is.
  if (numkeys === 1 && script.includes("redis.call('SADD', KEYS[1], ARGV[1])")) {
    const [target, ...sources] = args as [string, ...string[]]
    const held = new Set(await server.smembers(k))
    if (!sources.some((member) => held.has(member))) return 0
    if (sources.includes(target) && held.has(target)) return 1
    await server.sadd(k, target)
    const others = sources.filter((member) => member !== target)
    if (others.length > 0) await server.srem(k, ...others)
    return 1
  }
  // The policy save, KEYS[1] the policies and ARGV[1] (here `args[0]`) the order: a policy not stored loses a place
  // left for its id, every stored policy without a place gets the next one in the order an object lists them, then the
  // row is written and placed when it has no place.
  if (numkeys === 2 && script.includes("redis.call('HSET', policies, id, ARGV[2])")) {
    const [orderKey, id, raw] = args as [string, string, string]
    if ((await server.hget(k, id)) === null) await server.hdel(orderKey, id)
    const places = await server.hgetall(orderKey)
    let next = 1
    for (const held of Object.values(places)) {
      if (Number.isSafeInteger(Number(held))) next = Math.max(next, Number(held) + 1)
    }
    for (const field of Object.keys(await server.hgetall(k))) {
      if (!(field in places)) await server.hset(orderKey, field, String(next++))
    }
    await server.hset(k, id, raw)
    if ((await server.hget(orderKey, id)) === null) await server.hset(orderKey, id, String(next))
    return 1
  }
  // The policy delete: the row, then its place.
  if (numkeys === 2 && script.includes("redis.call('HDEL', KEYS[2], ARGV[1])")) {
    const [orderKey, id] = args as [string, string]
    await server.hdel(k, id)
    await server.hdel(orderKey, id)
    return 1
  }
  // The attribute merge's compare-and-set: the key becomes ARGV[3] only while it holds ARGV[2], or, when ARGV[1] is
  // '0', only while it is absent; the answer is 1 when it did, else 0.
  if (numkeys === 1 && script.includes("redis.call('SET', KEYS[1], ARGV[3])")) {
    const [present, expected, next] = args as [string, string, string]
    const held = await server.get(k)
    if (present === '0' ? held !== null : held !== expected) return 0
    await server.set(k, next)
    return 1
  }
  const call = /^\s*return redis\.call\('(\w+)', KEYS\[1\](, ARGV\[1\])?\)\s*$/.exec(script)
  if (call === null || numkeys !== 1) throw new Error(`this fake runs one-call scripts only: ${script}`)
  if (call[1] === 'GET') return server.get(k)
  if (call[1] === 'HGET') return server.hget(k, args[0]!)
  if (call[1] === 'HGETALL') return Object.entries(await server.hgetall(k)).flat()
  if (call[1] === 'HKEYS') return server.hkeys(k)
  if (call[1] === 'SMEMBERS') return server.smembers(k)
  throw new Error(`this fake does not run ${call[1]}`)
}

/** {@link AuthFakeRedis} with `eval`, which runs the adapter's scripts as {@link runScript} does. */
class ScriptingFakeRedis extends AuthFakeRedis {
  eval(script: string, numkeys: number, ...keysAndArgs: string[]): Promise<unknown> {
    return runScript(this, script, numkeys, keysAndArgs[0]!, keysAndArgs.slice(1))
  }
}

class FakeCluster implements IamRedis.ILike {
  readonly isCluster = true
  readonly options: { keyPrefix?: string; scaleReads?: unknown }
  readonly masters: FakeIoredis[]
  readonly slots: string[][] = []
  /** The `KEYS` and `SCAN` calls sent through the cluster object itself. */
  readonly listed: string[] = []
  /** The scripts sent with `EVAL`. */
  readonly evals: string[] = []
  private readonly known: FakeIoredis[]
  /** Each master's replica while it is behind: the master as it was when `lagReplicas()` ran. `null` when in sync. */
  private behind: AuthFakeRedis[] | null = null

  /** @param via - where the prefix is set: a cluster option, or `redisOptions`, which each master's client copies. */
  constructor(keyPrefix?: string, via: 'cluster' | 'redisOptions' = 'cluster') {
    this.options = keyPrefix === undefined ? {} : { keyPrefix }
    const nodePrefix = via === 'redisOptions' ? (keyPrefix ?? '') : ''
    this.masters = [0, 1, 2].map((i) => new FakeIoredis(new AuthFakeRedis(), nodePrefix, 7000 + i))
    this.known = [...this.masters]
    for (let slot = 0; slot < 16384; slot++) this.slots.push([`127.0.0.1:${7000 + this.ownerOf(slot)}`])
  }
  private ownerOf(slot: number): number {
    return Math.floor((slot * 3) / 16384)
  }
  /** Which master holds `key`, a name as the adapter passes it, before the cluster's prefix. */
  masterOf(key: string): number {
    return this.ownerOf(slotOf((this.options.keyPrefix ?? '') + key))
  }
  /** Drops a master from `nodes()` while `slots` still names it, as when its connection has ended. */
  forget(index: number): void {
    this.known.splice(this.known.indexOf(this.masters[index]!), 1)
  }
  /** Holds every replica where its master is now, as when the replication links are down. */
  lagReplicas(): void {
    this.behind = this.masters.map((m) => m.server.clone())
  }
  /** Lets the replicas catch up with their masters. */
  syncReplicas(): void {
    this.behind = null
  }
  nodes(role: 'all' | 'master' | 'slave' = 'all'): FakeIoredis[] {
    return role === 'slave' ? [] : [...this.known]
  }
  private at(key: string): { server: AuthFakeRedis; k: string } {
    const k = (this.options.keyPrefix ?? '') + key
    return { k, server: this.masters[this.ownerOf(slotOf(k))]!.server }
  }
  /** Where a read-only command on `key` goes: the replica when `scaleReads` sends reads there, else the master. */
  private readAt(key: string): { server: AuthFakeRedis; k: string } {
    const master = this.at(key)
    const scaleReads = this.options.scaleReads
    if (this.behind === null || scaleReads === undefined || scaleReads === 'master') return master
    return { k: master.k, server: this.behind[this.ownerOf(slotOf(master.k))]! }
  }
  /**
   * `EVAL` of a script that makes one call on `KEYS[1]`, run on the key's master and answered the way Lua answers it:
   * `HGETALL` as a flat list of fields and values.
   */
  async eval(script: string, numkeys: number, ...keysAndArgs: string[]): Promise<unknown> {
    this.evals.push(script)
    const { server, k } = this.at(keysAndArgs[0]!)
    const rest = keysAndArgs.slice(1)
    if (numkeys === 2) {
      const other = this.at(rest[0]!)
      if (other.server !== server) throw new Error("CROSSSLOT Keys in request don't hash to the same slot")
      rest[0] = other.k
    }
    return runScript(server, script, numkeys, k, rest)
  }
  get(key: string) {
    const { server, k } = this.readAt(key)
    return server.get(k)
  }
  set(key: string, value: string) {
    const { server, k } = this.at(key)
    return server.set(k, value)
  }
  async del(...keys: string[]) {
    let n = 0
    for (const key of keys) {
      const { server, k } = this.at(key)
      n += await server.del(k)
    }
    return n
  }
  hset(key: string, field: string, value: string) {
    const { server, k } = this.at(key)
    return server.hset(k, field, value)
  }
  hget(key: string, field: string) {
    const { server, k } = this.readAt(key)
    return server.hget(k, field)
  }
  hdel(key: string, ...fields: string[]) {
    const { server, k } = this.at(key)
    return server.hdel(k, ...fields)
  }
  hkeys(key: string) {
    const { server, k } = this.readAt(key)
    return server.hkeys(k)
  }
  hvals(key: string) {
    const { server, k } = this.readAt(key)
    return server.hvals(k)
  }
  hgetall(key: string) {
    const { server, k } = this.readAt(key)
    return server.hgetall(k)
  }
  sadd(key: string, ...members: string[]) {
    const { server, k } = this.at(key)
    return server.sadd(k, ...members)
  }
  srem(key: string, ...members: string[]) {
    const { server, k } = this.at(key)
    return server.srem(k, ...members)
  }
  smembers(key: string) {
    const { server, k } = this.readAt(key)
    return server.smembers(k)
  }
  keys(pattern: string) {
    this.listed.push(`KEYS ${pattern}`)
    return this.masters[0]!.server.keys(pattern)
  }
  scan(cursor: string, _match: 'MATCH', pattern: string, _count: 'COUNT', count: number) {
    this.listed.push(`SCAN ${cursor} MATCH ${pattern}`)
    return this.masters[0]!.server.scanPage(cursor, pattern, count)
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
// With `eval`, which a scope move needs: the adapter refuses one without it.
runAdapterCompliance('IamRedisAdapter', () => new IamRedisAdapter({ client: new ScriptingFakeRedis() }), {
  supports: OPTIONAL_SUPPORT.IamRedisAdapter,
})

runEngineCapabilityCompliance('IamRedisAdapter', () => new IamRedisAdapter({ client: new ScriptingFakeRedis() }))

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

    it('setSubjectAttributes refuses to merge onto a corrupt blob, and leaves it as it was', async () => {
      // Merged onto `{}`, the write would drop whatever the blob held; it is repaired by hand.
      await redis.set('attrs:user-1', 'not-json{')
      await expect(adapter.setSubjectAttributes('user-1', { team: 'A' })).rejects.toMatchObject({
        code: 'IAM_ATTRIBUTES_CORRUPT',
      })
      expect(await redis.get('attrs:user-1')).toBe('not-json{')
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
        expect.stringMatching(/its id "r\\ud800" is not well-formed text.*: save the role again/),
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

    // SECURITY: deleting a role takes its grants, so a ban role saved under a new id and deleted before its holders had
    // the new one was lifted for good. A policy holds no grants, so it is saved again and deleted.
    it.each([
      [
        'role',
        'IAM_UNREADABLE_ROLE',
        { roleId: 'r\uFFFD' },
        ': save the role again under a well-formed id, grant that id to every holder of this one and point the ' +
          'policies at it, and only then delete this one, since deleting it takes its grants',
      ],
      [
        'policy',
        'IAM_UNREADABLE_POLICY',
        { policyId: 'p\uFFFD' },
        ': save the row again under a well-formed id, and delete this one',
      ],
    ] as const)(
      'a %s 6.0.0 saved under such an id is refused, and the error says what to do',
      async (kind, code, meta, fix) => {
        const client = await stored(kind === 'role' ? { roles: [lone] } : { policies: [lonePolicy] }, ['member\0'])
        const { adapter, engine, reported } = await engineOn(client)
        await expect(kind === 'role' ? adapter.listRoles() : adapter.listPolicies()).rejects.toMatchObject({
          code,
          meta,
        })
        expect(reported).toHaveLength(1)
        expect(reported[0]).toContain('is not well-formed text, which Redis cannot keep in its field or its grants')
        expect(reported[0]?.endsWith(fix)).toBe(true)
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

// Shared by the two describes below: an `admin` role, twelve holders, and an adapter that collects its reports.
type Adapter = IamRedisAdapter<string, string, string, string>
const ADMIN: AccessControl.IRole = {
  id: 'admin',
  name: 'Admin',
  permissions: [{ action: 'delete', resource: 'post' }],
}
const HOLDERS = Array.from({ length: 12 }, (_, i) => `user-${i}`)

function setup(client: IamRedis.ILike): { adapter: Adapter; errors: string[] } {
  const errors: string[] = []
  const adapter = new IamRedisAdapter<string, string, string, string>({
    client,
    keyPrefix: 'iam:',
    onPolicyError: (err, ctx) => errors.push(`${ctx.rowId}: ${err.message}`),
  })
  return { adapter, errors }
}

/** Saves `admin` and grants it to every holder, the last one in a scope. */
async function grantAll(adapter: Adapter): Promise<void> {
  await adapter.saveRole(ADMIN)
  for (const [i, u] of HOLDERS.entries()) {
    await adapter.assignRole(u, 'admin', i === HOLDERS.length - 1 ? 'org-1' : undefined)
  }
}

/** Who holds `admin` again once a role is saved under the id: nobody, when the sweep reached every set. */
async function heldAfterRecreate(adapter: Adapter): Promise<string[]> {
  await adapter.saveRole(ADMIN)
  const held: string[] = []
  for (const u of HOLDERS) {
    const scoped = await adapter.getSubjectScopedRoles(u)
    if ((await adapter.getSubjectRoles(u)).includes('admin') || scoped.some((g) => g.role === 'admin')) held.push(u)
  }
  return held
}

/** The report the sweep makes when it may have missed some grants. */
const MAY_HAVE_MISSED = /^roles:admin: the role was deleted but some of its grants may not have been/

// SECURITY: ioredis puts its own `keyPrefix` in front of every key a command takes but not in front of a `KEYS`
// pattern, and a `Cluster` sends `KEYS` to one master. The sweep found no set, or one master's, and every grant it
// missed came back with the role id.
describe('deleteRole reaches the grants behind an ioredis keyPrefix and on every Cluster master', () => {
  it('ioredis with its own keyPrefix: no former holder keeps the role, and nothing is reported', async () => {
    const server = new AuthFakeRedis()
    const { adapter, errors } = setup(new FakeIoredis(server, 'app:'))
    await grantAll(adapter)
    // Control: the client put its prefix in front of the adapter's.
    expect(server.rawSet('app:iam:assignments:user-0')?.size).toBe(1)

    await adapter.deleteRole('admin')

    expect(await heldAfterRecreate(adapter)).toEqual([])
    expect(errors).toEqual([])
  })

  it('ioredis with its own keyPrefix: a role saved again under the id allows none of its former holders', async () => {
    const { IamEngine } = await import('../../../core/engine')
    const { adapter } = setup(new FakeIoredis(new AuthFakeRedis(), 'app:'))
    const engine = new IamEngine<string, string, string, string>({ adapter, cacheTTL: 0 })
    const post = { attributes: {}, id: 'p1', type: 'post' }
    await grantAll(adapter)
    expect(await engine.can('user-0', 'delete', post)).toBe(true)

    await engine.admin.deleteRole('admin')
    await engine.admin.saveRole({ ...ADMIN, name: 'Admin (another team)' })

    const allowed: string[] = []
    for (const u of HOLDERS) if (await engine.can(u, 'delete', post)) allowed.push(u)
    expect(allowed).toEqual([])
  })

  // Unescaped, the client's `app[1]:` is a glob class that misses its own sets and matches `app1:`.
  it('ioredis with a keyPrefix holding glob metacharacters: its own sets are swept, the look-alike is not', async () => {
    const server = new AuthFakeRedis()
    const mine = setup(new FakeIoredis(server, 'app[1]:'))
    const neighbour = setup(new FakeIoredis(server, 'app1:'))
    await grantAll(mine.adapter)
    await grantAll(neighbour.adapter)

    await mine.adapter.deleteRole('admin')

    expect(await heldAfterRecreate(mine.adapter)).toEqual([])
    expect(await neighbour.adapter.getSubjectRoles('user-0')).toEqual(['admin'])
  })

  // `KEYS` holds the server for the whole walk of the keyspace.
  it('ioredis: lists the sets with SCAN, following the cursor, and never sends KEYS', async () => {
    const client = new FakeIoredis(new AuthFakeRedis(), 'app:')
    const { adapter } = setup(client)
    await grantAll(adapter)

    await adapter.deleteRole('admin')

    expect(client.listed.filter((call) => call.startsWith('KEYS'))).toEqual([])
    const scans = client.listed.filter((call) => call.startsWith('SCAN'))
    expect(scans[0]).toBe('SCAN 0 MATCH app:iam:assignments:*')
    // Thirteen keys, at most five looked at a page.
    expect(scans).toHaveLength(3)
    expect(await heldAfterRecreate(adapter)).toEqual([])
  })

  it('ioredis whose own keyPrefix is not a string: reported, since the sweep cannot name the keys', async () => {
    const client = new FakeIoredis(new AuthFakeRedis(), 'app:')
    const { adapter, errors } = setup(client)
    await grantAll(adapter)
    Object.assign(client.options, { keyPrefix: new TextEncoder().encode('app:') })

    await adapter.deleteRole('admin')

    expect(client.listed).toEqual([])
    expect(errors).toHaveLength(1)
    expect(errors[0]).toMatch(MAY_HAVE_MISSED)
  })

  it('ioredis whose SCAN answers in a shape the adapter does not read: reported', async () => {
    const client = new FakeIoredis(new AuthFakeRedis(), 'app:')
    const { adapter, errors } = setup(client)
    await grantAll(adapter)
    Object.assign(client, { scan: async () => ({ cursor: '0', keys: [] }) })

    await adapter.deleteRole('admin')

    expect(await heldAfterRecreate(adapter)).toHaveLength(HOLDERS.length)
    expect(errors).toHaveLength(1)
    expect(errors[0]).toMatch(MAY_HAVE_MISSED)
    expect(errors[0]).toContain('SCAN answered in a shape')
  })

  // ioredis does not put its own prefix in front of a `KEYS` pattern either.
  it('a client shaped like ioredis without scan: KEYS with its own keyPrefix in the pattern, and every set swept', async () => {
    const client = new FakeIoredis(new AuthFakeRedis(), 'app:')
    Object.assign(client, { scan: undefined })
    const { adapter, errors } = setup(client)
    await grantAll(adapter)

    await adapter.deleteRole('admin')

    expect(client.listed).toEqual(['KEYS app:iam:assignments:*'])
    expect(await heldAfterRecreate(adapter)).toEqual([])
    expect(errors).toEqual([])
  })

  it.each([
    ['without a keyPrefix', undefined, 'cluster'],
    ['with keyPrefix as a cluster option', 'app:', 'cluster'],
    ['with keyPrefix in redisOptions, which each master client carries too', 'app:', 'redisOptions'],
  ] as const)('Cluster %s: every master is swept, and nothing is reported', async (_label, prefix, via) => {
    const cluster = new FakeCluster(prefix, via)
    const { adapter, errors } = setup(cluster)
    await grantAll(adapter)
    // Control: every master holds grants, so a sweep of one is not enough.
    expect(new Set(HOLDERS.map((u) => cluster.masterOf(`iam:assignments:${u}`))).size).toBe(3)

    await adapter.deleteRole('admin')

    expect(await heldAfterRecreate(adapter)).toEqual([])
    expect(errors).toEqual([])
    // Nothing went through the cluster object, which reaches one master.
    expect(cluster.listed).toEqual([])
  })

  it('Cluster: a slot whose master the client has no connection to is reported; the masters it has are swept', async () => {
    const cluster = new FakeCluster('app:')
    const { adapter, errors } = setup(cluster)
    await grantAll(adapter)
    cluster.forget(2)

    await adapter.deleteRole('admin')

    const onForgotten = HOLDERS.filter((u) => cluster.masterOf(`iam:assignments:${u}`) === 2)
    expect(onForgotten.length).toBeGreaterThan(0)
    expect(await heldAfterRecreate(adapter)).toEqual(onForgotten)
    expect(errors).toHaveLength(1)
    expect(errors[0]).toMatch(MAY_HAVE_MISSED)
  })

  it('Cluster: a master whose SCAN fails does not stop the others, and deleteRole then rejects with it', async () => {
    const cluster = new FakeCluster()
    const { adapter } = setup(cluster)
    await grantAll(adapter)
    cluster.masters[1]!.scanFails = new Error('connection lost')

    await expect(adapter.deleteRole('admin')).rejects.toThrow('connection lost')

    expect(await heldAfterRecreate(adapter)).toEqual(
      HOLDERS.filter((u) => cluster.masterOf(`iam:assignments:${u}`) === 1),
    )
  })

  it('Cluster: a master whose client cannot SCAN is reported, and the others are swept', async () => {
    const cluster = new FakeCluster()
    const { adapter, errors } = setup(cluster)
    await grantAll(adapter)
    Object.assign(cluster.masters[1]!, { scan: undefined })

    await adapter.deleteRole('admin')

    expect(await heldAfterRecreate(adapter)).toEqual(
      HOLDERS.filter((u) => cluster.masterOf(`iam:assignments:${u}`) === 1),
    )
    expect(errors).toHaveLength(1)
    expect(errors[0]).toMatch(MAY_HAVE_MISSED)
  })

  it('Cluster: a failed SCAN does not hide a doubt; both are reported and deleteRole rejects', async () => {
    const cluster = new FakeCluster()
    const { adapter, errors } = setup(cluster)
    await grantAll(adapter)
    cluster.masters[1]!.scanFails = new Error('connection lost')
    cluster.forget(2)

    await expect(adapter.deleteRole('admin')).rejects.toThrow('connection lost')

    expect(errors).toEqual([expect.stringMatching(MAY_HAVE_MISSED), expect.stringMatching(MAY_HAVE_MISSED)])
    expect(errors.join('\n')).toContain('some slots belong to no master')
    expect(errors.join('\n')).toContain('could not all be listed (connection lost)')
    expect(await heldAfterRecreate(adapter)).toEqual(
      HOLDERS.filter((u) => cluster.masterOf(`iam:assignments:${u}`) !== 0),
    )
  })

  it.each([
    ['has no node list', (c: FakeCluster) => Object.assign(c, { nodes: undefined }), HOLDERS.length],
    [
      'lists no master',
      (c: FakeCluster) => {
        for (const i of [0, 1, 2]) c.forget(i)
      },
      HOLDERS.length,
    ],
    ['has no slot map', (c: FakeCluster) => Object.assign(c, { slots: undefined }), 0],
  ] as const)('Cluster whose client %s: reported', async (_label, damage, left) => {
    const cluster = new FakeCluster()
    const { adapter, errors } = setup(cluster)
    await grantAll(adapter)
    damage(cluster)

    await adapter.deleteRole('admin')

    expect(await heldAfterRecreate(adapter)).toHaveLength(left)
    expect(cluster.listed).toEqual([])
    expect(errors).toHaveLength(1)
    expect(errors[0]).toMatch(MAY_HAVE_MISSED)
  })
})

// SECURITY: `deleteRole` rewrote the `inherits` edges before it swept the grants, and a role row it could not read
// stopped the rewrite with a throw. The role was gone by then and its grants stayed, so a role saved again under the
// id went back to every former holder. In the sweep, one set it could not read or write stopped it the same way, a
// `SCAN` that failed part way dropped the sets its earlier pages had found, and either throw skipped the reports.
describe('deleteRole takes the grants whatever else fails', () => {
  it('a role row it cannot read stops the inherits rewrite, not the grant sweep, and deleteRole still rejects', async () => {
    const client = new FakeIoredis(new AuthFakeRedis())
    const { adapter, errors } = setup(client)
    await grantAll(adapter)
    await client.hset('iam:roles', 'broken', '{not json')

    await expect(adapter.deleteRole('admin')).rejects.toThrow('IAM_UNREADABLE_ROLE')

    expect(errors).toHaveLength(1)
    expect(errors[0]).toMatch(/^broken: /)
    expect(await heldAfterRecreate(adapter)).toEqual([])
  })

  it('a grant sweep that fails on one master does not stop the inherits rewrite, and deleteRole rejects', async () => {
    const cluster = new FakeCluster()
    const { adapter } = setup(cluster)
    await grantAll(adapter)
    await adapter.saveRole({ id: 'editor', inherits: ['admin'], name: 'Editor', permissions: [] })
    cluster.masters[1]!.scanFails = new Error('connection lost')

    await expect(adapter.deleteRole('admin')).rejects.toThrow('connection lost')

    expect((await adapter.getRole('editor'))?.inherits ?? []).toEqual([])
    expect(await heldAfterRecreate(adapter)).toEqual(
      HOLDERS.filter((u) => cluster.masterOf(`iam:assignments:${u}`) === 1),
    )
  })

  it("when both fail, the grants it reached are gone, both are reported, and the sweep's error is the one thrown", async () => {
    const cluster = new FakeCluster()
    const { adapter, errors } = setup(cluster)
    await grantAll(adapter)
    await cluster.hset('iam:roles', 'broken', '{not json')
    cluster.masters[1]!.scanFails = new Error('connection lost')

    await expect(adapter.deleteRole('admin')).rejects.toThrow('connection lost')

    expect(errors).toEqual([expect.stringMatching(/^broken: /), expect.stringMatching(MAY_HAVE_MISSED)])
    expect(await heldAfterRecreate(adapter)).toEqual(
      HOLDERS.filter((u) => cluster.masterOf(`iam:assignments:${u}`) === 1),
    )
  })

  it('a key under the prefix that is not a set does not stop the sweep; it is reported, and deleteRole rejects', async () => {
    const server = new AuthFakeRedis()
    const errors: string[] = []
    // No keyPrefix, so the sweep's pattern is `assignments:*`, and another app's string key matches it.
    const adapter = new IamRedisAdapter<string, string, string, string>({
      client: new FakeIoredis(server),
      onPolicyError: (err, ctx) => errors.push(`${ctx.rowId}: ${err.message}`),
    })
    await grantAll(adapter)
    await server.set('assignments:2026-q1', 'quarterly report')

    await expect(adapter.deleteRole('admin')).rejects.toThrow('WRONGTYPE')

    expect(await heldAfterRecreate(adapter)).toEqual([])
    expect(errors).toEqual([expect.stringMatching(MAY_HAVE_MISSED)])
    expect(errors[0]).toContain('could not be swept (WRONGTYPE')
    expect(errors[0]).toContain(': assignments:2026-q1.')
  })

  /** The first set the sweep reaches on a Cluster: if a failure there stops the sweep, no set after it is swept. */
  function firstSwept(cluster: FakeCluster): string {
    const onFirstMaster = HOLDERS.filter((u) => cluster.masterOf(`iam:assignments:${u}`) === 0).sort()
    expect(onFirstMaster.length).toBeGreaterThan(0)
    return onFirstMaster[0]!
  }

  /** Makes every read of `subjectId`'s set fail, as a connection that closed under that one command does. */
  function failReadOf(cluster: FakeCluster, subjectId: string): () => void {
    const smembers = cluster.smembers.bind(cluster)
    cluster.smembers = async (key: string) => {
      if (key === `iam:assignments:${subjectId}`) throw new Error('Connection is closed.')
      return smembers(key)
    }
    return () => {
      cluster.smembers = smembers
    }
  }

  it('Cluster: a set it cannot read stops neither its master nor the others; it is reported, and deleteRole rejects', async () => {
    const cluster = new FakeCluster()
    const { adapter, errors } = setup(cluster)
    await grantAll(adapter)
    const victim = firstSwept(cluster)
    const restore = failReadOf(cluster, victim)

    await expect(adapter.deleteRole('admin')).rejects.toThrow('Connection is closed.')

    restore()
    expect(await heldAfterRecreate(adapter)).toEqual([victim])
    expect(errors).toEqual([expect.stringMatching(MAY_HAVE_MISSED)])
    expect(errors[0]).toContain(`could not be swept (Connection is closed.): iam:assignments:${victim}.`)
  })

  it('Cluster: a set it cannot read does not hide a doubt; both are reported', async () => {
    const cluster = new FakeCluster()
    const { adapter, errors } = setup(cluster)
    await grantAll(adapter)
    cluster.forget(2)
    const restore = failReadOf(cluster, firstSwept(cluster))

    await expect(adapter.deleteRole('admin')).rejects.toThrow('Connection is closed.')

    restore()
    expect(errors).toEqual([expect.stringMatching(MAY_HAVE_MISSED), expect.stringMatching(MAY_HAVE_MISSED)])
    expect(errors.join('\n')).toContain('some slots belong to no master')
  })

  it('a SCAN that fails part way still sweeps the sets its earlier pages found; it is reported, and deleteRole rejects', async () => {
    const client = new FakeIoredis(new AuthFakeRedis())
    const { adapter, errors } = setup(client)
    await grantAll(adapter)
    const firstPage = new Set((await client.server.scanPage('0', 'iam:assignments:*', 1000))[1])
    const scan = client.scan.bind(client)
    client.scan = async (cursor: string, match: 'MATCH', pattern: string, count: 'COUNT', n: number) => {
      if (cursor !== '0') throw new Error('SCAN page 2 failed')
      return scan(cursor, match, pattern, count, n)
    }

    await expect(adapter.deleteRole('admin')).rejects.toThrow('SCAN page 2 failed')

    expect(firstPage.size).toBeGreaterThan(0)
    expect(await heldAfterRecreate(adapter)).toEqual(HOLDERS.filter((u) => !firstPage.has(`iam:assignments:${u}`)))
    expect(errors).toEqual([expect.stringMatching(MAY_HAVE_MISSED)])
    expect(errors[0]).toContain('could not all be listed (SCAN page 2 failed)')
  })
})

// SECURITY: the grants went first and the `inherits` edges after them, so every edge was still there while the sweep
// walked the keyspace. A role saved again under the id meanwhile went to everyone holding a role that inherited the old
// one, until the rewrite reached that role.
describe('deleteRole takes the inherits edges away before it sweeps the grants', () => {
  it('a role saved again under the id while the grants go is not inherited through an old edge', async () => {
    const { IamEngine } = await import('../../../core/engine')
    const client = new FakeIoredis(new AuthFakeRedis())
    const { adapter } = setup(client)
    const engine = new IamEngine<string, string, string, string>({ adapter, cacheTTL: 0 })
    await grantAll(adapter)
    await adapter.saveRole({ id: 'editor', inherits: ['admin'], name: 'Editor', permissions: [] })
    await adapter.assignRole('erin', 'editor')
    let midSweep: { editorInherits: readonly string[]; erinCanDelete: boolean } | null | undefined
    const smembers = client.smembers.bind(client)
    client.smembers = async (key: string) => {
      if (midSweep === undefined) {
        midSweep = null
        await adapter.saveRole({ ...ADMIN, name: 'Admin v2' })
        midSweep = {
          editorInherits: (await adapter.getRole('editor'))?.inherits ?? [],
          erinCanDelete: await engine.can('erin', 'delete', { attributes: {}, type: 'post' }),
        }
      }
      return smembers(key)
    }

    await adapter.deleteRole('admin')

    expect(midSweep).toEqual({ editorInherits: [], erinCanDelete: false })
  })
})

/** A {@link FakeCluster} whose server refuses every `EVAL` with `refusal`, as one whose ACL has no `+eval` does. */
function refusingEval(refusal = "NOPERM User iam has no permissions to run the 'eval' command"): FakeCluster {
  const cluster = new FakeCluster()
  cluster.eval = async () => {
    throw new Error(refusal)
  }
  return cluster
}

// SECURITY: the inherits rewrite read every role row once and wrote each changed copy back. A `saveRole` landing in
// between was undone, a permission it took away included, and a role deleted in between was stored again.
describe("deleteRole's inherits rewrite writes a role back only over the row it read", () => {
  const refund = { action: 'refund', resource: 'invoice' }
  const v1: AccessControl.IRole = { id: 'editor', inherits: ['admin'], name: 'Editor v1', permissions: [refund] }
  const v2: AccessControl.IRole = { id: 'editor', inherits: ['admin'], name: 'Editor v2', permissions: [] }
  const clients = [
    ['a client without eval, which reads the row again before the write', () => new FakeIoredis(new AuthFakeRedis())],
    ['a client with eval, which compares and writes in one script', () => new FakeCluster()],
    ['a client whose server refuses EVAL, which reads the row again before the write', () => refusingEval()],
  ] as const

  // The client whose server refuses EVAL warns that the race stays open; the warning has its own tests below.
  let warn: ReturnType<typeof vi.spyOn>
  beforeEach(() => {
    warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
  })
  afterEach(() => {
    warn.mockRestore()
  })

  /** Runs `during` once, right after the rewrite has read the roles hash. */
  function afterTheRolesAreRead(client: IamRedis.ILike, during: () => Promise<unknown>): void {
    const hgetall = client.hgetall.bind(client)
    let fired = false
    client.hgetall = async (key: string) => {
      const rows = await hgetall(key)
      if (!fired && key === 'iam:roles') {
        fired = true
        await during()
      }
      return rows
    }
  }

  async function expectEditorV2WithoutTheEdge(adapter: Adapter): Promise<void> {
    const editor = await adapter.getRole('editor')
    expect(editor?.name).toBe('Editor v2')
    expect(editor?.permissions).toEqual([])
    expect(editor?.inherits ?? []).toEqual([])
  }

  it.each(clients)('%s: a saveRole that lands meanwhile is kept, and the edge still goes', async (_label, make) => {
    const client = make()
    const { adapter } = setup(client)
    await adapter.saveRole(ADMIN)
    await adapter.saveRole(v1)
    afterTheRolesAreRead(client, () => adapter.saveRole(v2))

    await adapter.deleteRole('admin')

    await expectEditorV2WithoutTheEdge(adapter)
  })

  it.each(clients)('%s: a role deleted meanwhile is not stored again', async (_label, make) => {
    const client = make()
    const { adapter } = setup(client)
    await adapter.saveRole(ADMIN)
    await adapter.saveRole(v1)
    afterTheRolesAreRead(client, () => client.hdel('iam:roles', 'editor'))

    await adapter.deleteRole('admin')

    expect(await adapter.getRole('editor')).toBeNull()
  })

  // SECURITY: without the script, a deleteRole of the inheriting role itself that lands between the read again and the
  // HSET is undone by that HSET, which stores the deleted row again, its permissions included. Nobody holds it, since
  // that deleteRole swept its grants, but the role is there to grant again, and nothing said so.
  const readingAgain = [clients[0], clients[2]] as const

  /** Runs `during` once, right after the rewrite has read role `editor` again, before it writes the row back. */
  function justBeforeTheWrite(client: IamRedis.ILike, during: () => Promise<unknown>): void {
    const hget = client.hget.bind(client)
    let fired = false
    client.hget = async (key: string, field: string) => {
      const row = await hget(key, field)
      if (!fired && key === 'iam:roles' && field === 'editor') {
        fired = true
        await during()
      }
      return row
    }
  }

  /** Runs `during` once, right after the first `HSET` of role `editor`. */
  function rightAfterTheWrite(client: IamRedis.ILike, during: () => Promise<unknown>): void {
    const hset = client.hset.bind(client)
    let fired = false
    client.hset = async (key: string, field: string, value: string) => {
      const added = await hset(key, field, value)
      if (!fired && key === 'iam:roles' && field === 'editor') {
        fired = true
        await during()
      }
      return added
    }
  }

  const STORED_AGAIN =
    'roles:admin: role "editor" was deleted while its edge to this role was taken away, and that write'

  it.each(readingAgain)(
    '%s: a deleteRole of that role just before the write is undone again, and reported',
    async (_label, make) => {
      const client = make()
      const { adapter, errors } = setup(client)
      await adapter.saveRole(ADMIN)
      await adapter.saveRole(v1)
      await adapter.assignRole('erin', 'editor')
      justBeforeTheWrite(client, () => adapter.deleteRole('editor'))

      await adapter.deleteRole('admin')

      expect(await client.hget('iam:roles', 'editor')).toBeNull()
      expect(await adapter.getSubjectRoles('erin')).toEqual([])
      expect(errors).toEqual([`${STORED_AGAIN} stored it again for a moment: it was removed again.`])
    },
  )

  it.each(readingAgain)('%s: a save of that role right after the write is kept, and reported', async (_label, make) => {
    const client = make()
    const { adapter, errors } = setup(client)
    await adapter.saveRole(ADMIN)
    await adapter.saveRole(v1)
    justBeforeTheWrite(client, () => adapter.deleteRole('editor'))
    rightAfterTheWrite(client, () => adapter.saveRole(v2))

    await adapter.deleteRole('admin')

    expect((await adapter.getRole('editor'))?.name).toBe('Editor v2')
    expect(errors).toEqual([
      `${STORED_AGAIN} stored it again. It has changed since, so it was kept: delete it again unless that was a save meant to stand.`,
    ])
  })

  it('a row stored again that cannot be removed again is reported, and deleteRole rejects once the grants are swept', async () => {
    const client = new FakeIoredis(new AuthFakeRedis())
    const { adapter, errors } = setup(client)
    await grantAll(adapter)
    await adapter.saveRole(v1)
    justBeforeTheWrite(client, () => adapter.deleteRole('editor'))
    const hdel = client.hdel.bind(client)
    rightAfterTheWrite(client, async () => {
      client.hdel = async () => {
        throw new Error("NOPERM User iam has no permissions to run the 'hdel' command")
      }
    })

    await expect(adapter.deleteRole('admin')).rejects.toThrow(/'hdel' command/)

    client.hdel = hdel
    expect((await adapter.getRole('editor'))?.inherits ?? []).toEqual([])
    expect(errors).toEqual([
      `${STORED_AGAIN} stored it again. It could not be removed again (NOPERM User iam has no permissions to run the 'hdel' command): delete it again.`,
    ])
    expect(await heldAfterRecreate(adapter)).toEqual([])
  })

  it('control: with eval, a deleteRole of that role just before the script leaves it deleted, and reports nothing', async () => {
    const cluster = new FakeCluster()
    const { adapter, errors } = setup(cluster)
    await adapter.saveRole(ADMIN)
    await adapter.saveRole(v1)
    const run = cluster.eval.bind(cluster)
    let fired = false
    cluster.eval = async (script: string, numkeys: number, ...keysAndArgs: string[]) => {
      if (!fired && script.includes('HSET')) {
        fired = true
        await adapter.deleteRole('editor')
      }
      return run(script, numkeys, ...keysAndArgs)
    }

    await adapter.deleteRole('admin')

    expect(fired).toBe(true)
    expect(await cluster.hget('iam:roles', 'editor')).toBeNull()
    expect(errors).toEqual([])
  })

  it('with eval, a saveRole that lands just before the write is kept as well', async () => {
    const cluster = new FakeCluster()
    const { adapter } = setup(cluster)
    await adapter.saveRole(ADMIN)
    await adapter.saveRole(v1)
    // Lands right before the command that writes the row back, whichever command that is.
    let landed = false
    const land = async (): Promise<void> => {
      if (landed) return
      landed = true
      await adapter.saveRole(v2)
    }
    const hset = cluster.hset.bind(cluster)
    cluster.hset = async (key: string, field: string, value: string) => {
      if (field === 'editor') await land()
      return hset(key, field, value)
    }
    const run = cluster.eval.bind(cluster)
    cluster.eval = async (script: string, numkeys: number, ...keysAndArgs: string[]) => {
      if (script.includes('HSET')) await land()
      return run(script, numkeys, ...keysAndArgs)
    }

    await adapter.deleteRole('admin')

    expect(landed).toBe(true)
    await expectEditorV2WithoutTheEdge(adapter)
  })

  it('a role row it cannot read does not stop the rewrite of the others', async () => {
    const client = new FakeIoredis(new AuthFakeRedis())
    const { adapter, errors } = setup(client)
    await adapter.saveRole(ADMIN)
    await client.hset('iam:roles', 'broken', '{not json')
    await adapter.saveRole({ id: 'viewer', inherits: ['admin'], name: 'Viewer', permissions: [] })
    await adapter.saveRole(v2)

    await expect(adapter.deleteRole('admin')).rejects.toThrow('IAM_UNREADABLE_ROLE')

    expect((await adapter.getRole('viewer'))?.inherits ?? []).toEqual([])
    await expectEditorV2WithoutTheEdge(adapter)
    expect(errors).toEqual([expect.stringMatching(/^broken: /)])
  })

  it('a row that changes before every write stops the rewrite after a few tries; it is reported, and the grants go', async () => {
    const cluster = new FakeCluster()
    const { adapter, errors } = setup(cluster)
    await grantAll(adapter)
    await adapter.saveRole(v1)
    let version = 1
    const run = cluster.eval.bind(cluster)
    cluster.eval = async (script: string, numkeys: number, ...keysAndArgs: string[]) => {
      if (script.includes('HSET')) {
        version += 1
        await cluster.hset('iam:roles', 'editor', JSON.stringify({ ...v1, name: `Editor v${version}` }))
      }
      return run(script, numkeys, ...keysAndArgs)
    }

    await expect(adapter.deleteRole('admin')).rejects.toThrow(/"editor" changed/)

    cluster.eval = run
    expect(version).toBeLessThan(10)
    expect(errors).toEqual([expect.stringMatching(/^roles:admin: the role was deleted but role "editor" may still/)])
    expect(await heldAfterRecreate(adapter)).toEqual([])
  })

  /**
   * Makes `client` answer the way ioredis reads bytes that are not UTF-8, written by another client: Redis keeps them,
   * and each bad sequence reads back as U+FFFD. A lone surrogate in the fake's store stands for such bytes.
   */
  function readThroughUtf8(client: IamRedis.ILike): void {
    const wire = (text: string): string => Buffer.from(text, 'utf8').toString('utf8')
    const hget = client.hget.bind(client)
    const hgetall = client.hgetall.bind(client)
    const run = client.eval?.bind(client)
    client.hget = async (key: string, field: string) => {
      const value = await hget(key, field)
      return value === null ? null : wire(value)
    }
    client.hgetall = async (key: string) =>
      Object.fromEntries(Object.entries(await hgetall(key)).map(([field, value]) => [wire(field), wire(value)]))
    if (run !== undefined) {
      client.eval = async (script: string, numkeys: number, ...keysAndArgs: string[]) => {
        const reply = await run(script, numkeys, ...keysAndArgs)
        return typeof reply === 'string' ? wire(reply) : reply
      }
    }
  }

  const notUtf8 = JSON.stringify(v1).replace('Editor v1', 'Editor v1 \uD800')

  // SECURITY: Lua compares the bytes Redis keeps, and the client what it decoded. Such a row never compares equal, so
  // the script never writes it, and an answer of what the field held looks like a write: the row would keep its edge
  // to the deleted role, and nothing would say so.
  it('with eval, a row that does not read back as it is kept is not taken for written; it is reported, and the grants go', async () => {
    const cluster = new FakeCluster()
    const { adapter, errors } = setup(cluster)
    await grantAll(adapter)
    await cluster.hset('iam:roles', 'editor', notUtf8)
    readThroughUtf8(cluster)

    await expect(adapter.deleteRole('admin')).rejects.toThrow(/"editor" does not read back as it is stored/)

    expect((await adapter.getRole('editor'))?.inherits).toEqual(['admin'])
    expect(errors).toEqual([
      expect.stringMatching(
        /^roles:admin: the role was deleted but role "editor" may still inherit it: that row does not/,
      ),
    ])
    expect(await heldAfterRecreate(adapter)).toEqual([])
  })

  it('without eval, such a row is written back as it reads, without the edge', async () => {
    const client = new FakeIoredis(new AuthFakeRedis())
    const { adapter, errors } = setup(client)
    await grantAll(adapter)
    await client.hset('iam:roles', 'editor', notUtf8)
    readThroughUtf8(client)

    await adapter.deleteRole('admin')

    const editor = await adapter.getRole('editor')
    expect(editor?.name).toBe('Editor v1 \uFFFD')
    expect(editor?.inherits ?? []).toEqual([])
    expect(errors).toEqual([])
    expect(await heldAfterRecreate(adapter)).toEqual([])
  })
})

// SECURITY: up to 6.0.0, deleteRole sent no EVAL outside the legacy migration, so a patch must not make it need `+eval`.
// A server that refuses the rewrite's script gets the write a client without eval gets, and the race that leaves open
// is named once.
describe('a server that refuses EVAL still loses the inherits edges to a deleted role', () => {
  const editor: AccessControl.IRole = { id: 'editor', inherits: ['admin'], name: 'Editor', permissions: [] }
  const viewer: AccessControl.IRole = { id: 'viewer', inherits: ['admin'], name: 'Viewer', permissions: [] }

  /** Every `console.warn` that `run` makes, as one string per call. */
  async function warningsDuring(run: () => Promise<void>): Promise<string[]> {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      await run()
      return warn.mock.calls.map((args) => args.map(String).join(' '))
    } finally {
      warn.mockRestore()
    }
  }

  it.each([
    ['NOPERM', "NOPERM User iam has no permissions to run the 'eval' command", 'NOPERM User iam has no permissions'],
    [
      'an unknown command',
      `ERR unknown command 'eval', with args beginning with: 'local held' '1' 'iam:roles' 'editor' '{"id":"editor"'`,
      "ERR unknown command 'eval')",
    ],
  ])('%s: the edges go, deleteRole resolves, and the adapter warns once', async (_label, refusal, said) => {
    const { adapter, errors } = setup(refusingEval(refusal))
    const warnings = await warningsDuring(async () => {
      for (let round = 0; round < 2; round++) {
        await grantAll(adapter)
        await adapter.saveRole(editor)
        await adapter.saveRole(viewer)
        await adapter.deleteRole('admin')
        expect((await adapter.getRole('editor'))?.inherits ?? []).toEqual([])
        expect((await adapter.getRole('viewer'))?.inherits ?? []).toEqual([])
      }
    })

    expect(warnings).toEqual([expect.stringMatching(/^\[@gentleduck\/iam:redis\] the server refused EVAL \(/)])
    // An unknown-command error repeats the arguments, the script and the row among them; the warning leaves them out.
    expect(warnings[0]).toContain(said)
    expect(warnings[0]).not.toContain('with args')
    expect(warnings[0]).toContain('+eval')
    expect(errors).toEqual([])
    expect(await heldAfterRecreate(adapter)).toEqual([])
  })

  it('each adapter warns once of its own', async () => {
    const client = refusingEval()
    const warnings = await warningsDuring(async () => {
      for (const { adapter } of [setup(client), setup(client)]) {
        await grantAll(adapter)
        await adapter.saveRole(editor)
        await adapter.deleteRole('admin')
      }
    })
    expect(warnings).toHaveLength(2)
  })

  /** The report of a role whose row the rewrite could not write, for `editor`, which inherited `admin`. */
  const couldNotWrite = (because: string): string =>
    `roles:admin: the role was deleted but role "editor" may still inherit it: its row could not be written (${because}). ` +
    'Call deleteRole again once that is fixed.'

  it('a refusal the write without eval meets as well rejects deleteRole once the grants are swept; it is reported, and warns nothing', async () => {
    const cluster = refusingEval()
    const { adapter, errors } = setup(cluster)
    await grantAll(adapter)
    await adapter.saveRole(editor)
    const hset = cluster.hset.bind(cluster)
    cluster.hset = async () => {
      throw new Error("NOPERM User iam has no permissions to run the 'hset' command")
    }
    const warnings = await warningsDuring(async () => {
      await expect(adapter.deleteRole('admin')).rejects.toThrow(/'hset' command/)
    })
    cluster.hset = hset

    expect(warnings).toEqual([])
    expect((await adapter.getRole('editor'))?.inherits).toEqual(['admin'])
    expect(errors).toEqual([couldNotWrite("NOPERM User iam has no permissions to run the 'hset' command")])
    expect(await heldAfterRecreate(adapter)).toEqual([])
  })

  // Valkey 9 answers a command inside the script that the ACL forbids, such as HSET for a user with -hset, with this
  // error and not with NOPERM. It is not a refused EVAL, so it is not written without the script either.
  const forbiddenInScript =
    "ERR ACL failure in script: User nohset has no permissions to run the 'hset' command script: on @user_script:4."

  it.each([
    ['any other EVAL error', 'Connection is closed.'],
    ['a command the script may not run, as Valkey 9 answers it', forbiddenInScript],
  ])(
    '%s still rejects deleteRole once the grants are swept; it is reported, and warns nothing',
    async (_label, error) => {
      const { adapter, errors } = setup(refusingEval(error))
      await grantAll(adapter)
      await adapter.saveRole(editor)
      const warnings = await warningsDuring(async () => {
        await expect(adapter.deleteRole('admin')).rejects.toThrow(error)
      })

      expect(warnings).toEqual([])
      expect((await adapter.getRole('editor'))?.inherits).toEqual(['admin'])
      expect(errors).toEqual([couldNotWrite(error)])
      expect(await heldAfterRecreate(adapter)).toEqual([])
    },
  )
})

// Without `onPolicyError`, these reports said `malformed row "roles:<id>"`, though no row is malformed, so whoever looks
// through the log for a sweep that did not finish does not find one.
describe('without onPolicyError, a sweep that could not finish is logged as one', () => {
  /** What `deleteRole('admin')` warns with no hook set, after `damage` runs on a granted store. */
  async function warningsOf(client: IamRedis.ILike, damage?: () => unknown): Promise<string[]> {
    const adapter = new IamRedisAdapter<string, string, string, string>({ client, keyPrefix: 'iam:' })
    await grantAll(adapter)
    await damage?.()
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      await adapter.deleteRole('admin').catch(() => undefined)
      return warn.mock.calls.map((args) => args.map(String).join(' '))
    } finally {
      warn.mockRestore()
    }
  }

  it('a client with no way to list keys', async () => {
    const r = new AuthFakeRedis()
    const blind: IamRedis.ILike = {
      del: r.del.bind(r),
      get: r.get.bind(r),
      hdel: r.hdel.bind(r),
      hget: r.hget.bind(r),
      hgetall: r.hgetall.bind(r),
      hkeys: r.hkeys.bind(r),
      hset: r.hset.bind(r),
      hvals: r.hvals.bind(r),
      sadd: r.sadd.bind(r),
      set: r.set.bind(r),
      smembers: r.smembers.bind(r),
      srem: r.srem.bind(r),
    }
    expect(await warningsOf(blind)).toEqual([
      '[@gentleduck/iam:redis] unfinished sweep "roles:admin": the role was deleted but its grants were not: this ' +
        'client exposes no `keys`, so the assignment sets cannot be enumerated. Revoke them explicitly, or pass a ' +
        'client (ioredis, node-redis v4+) that implements it.',
    ])
  })

  it('a Cluster with a slot that belongs to no master the client can scan', async () => {
    const cluster = new FakeCluster()
    expect(await warningsOf(cluster, () => cluster.forget(2))).toEqual([
      '[@gentleduck/iam:redis] unfinished sweep "roles:admin": the role was deleted but some of its grants may not ' +
        'have been: some slots belong to no master the cluster client can scan. Revoke them explicitly, or call ' +
        'deleteRole again once that is fixed.',
    ])
  })

  it('control: a role row it cannot read is still logged as a malformed row', async () => {
    const client = new FakeIoredis(new AuthFakeRedis())
    const warnings = await warningsOf(client, () => client.hset('iam:roles', 'broken', '{not json'))
    expect(warnings).toHaveLength(1)
    expect(warnings[0]).toMatch(/^\[@gentleduck\/iam:redis\] malformed row "broken": /)
  })
})

// SECURITY: with `scaleReads` other than 'master', ioredis sends a read-only command to a replica, and a replica that is
// behind answers with the state before the latest write. Read there, the sweep missed the newest grants, assignRole's
// checks found a role deleted a moment ago, revokeRole without a scope left the newest grant, and the inherits rewrite
// and the attribute merge wrote an old version back.
describe('on a Cluster that reads from replicas, a read that a write depends on goes to the master', () => {
  /** A Cluster whose read-only commands go where `scaleReads` sends them. */
  function replicaReading(scaleReads: unknown, keyPrefix?: string): FakeCluster {
    const cluster = new FakeCluster(keyPrefix)
    cluster.options.scaleReads = scaleReads
    return cluster
  }

  it.each([
    ["scaleReads 'slave'", 'slave'],
    ["scaleReads 'all'", 'all'],
    ['a scaleReads function', () => []],
  ] as const)('%s: deleteRole removes the grants the replicas have not seen', async (_label, scaleReads) => {
    const cluster = replicaReading(scaleReads, 'app:')
    const { adapter, errors } = setup(cluster)
    await adapter.saveRole(ADMIN)
    cluster.lagReplicas()
    for (const u of HOLDERS) await adapter.assignRole(u, 'admin')
    // Control: a read through the cluster comes from a replica that has not seen the grants.
    expect(await adapter.getSubjectRoles('user-0')).toEqual([])

    await adapter.deleteRole('admin')
    cluster.syncReplicas()

    expect(await heldAfterRecreate(adapter)).toEqual([])
    expect(errors).toEqual([])
  })

  it("deleteRole's inherits rewrite does not put back an older version of the inheriting role", async () => {
    const cluster = replicaReading('slave')
    const { adapter } = setup(cluster)
    await adapter.saveRole(ADMIN)
    const refund = { action: 'refund', resource: 'invoice' }
    await adapter.saveRole({ id: 'editor', inherits: ['admin'], name: 'Editor v1', permissions: [refund] })
    cluster.lagReplicas()
    // v2 takes the refund permission away.
    await adapter.saveRole({ id: 'editor', inherits: ['admin'], name: 'Editor v2', permissions: [] })

    await adapter.deleteRole('admin')
    cluster.syncReplicas()

    const editor = await adapter.getRole('editor')
    expect(editor?.name).toBe('Editor v2')
    expect(editor?.permissions).toEqual([])
    expect(editor?.inherits ?? []).toEqual([])
  })

  it('assignRole refuses a role deleted a moment ago, and keeps no grant of it', async () => {
    const cluster = replicaReading('slave')
    const { adapter } = setup(cluster)
    await adapter.saveRole(ADMIN)
    cluster.lagReplicas()
    await adapter.deleteRole('admin')

    await expect(adapter.assignRole('mallory', 'admin')).rejects.toThrow('IAM_ROLE_NOT_FOUND')

    cluster.syncReplicas()
    await adapter.saveRole(ADMIN)
    expect(await adapter.getSubjectRoles('mallory')).toEqual([])
  })

  it('assignRole grants a role saved a moment ago, before the replicas have it', async () => {
    const cluster = replicaReading('slave')
    const { adapter } = setup(cluster)
    cluster.lagReplicas()
    await adapter.saveRole(ADMIN)

    await adapter.assignRole('user-0', 'admin')

    cluster.syncReplicas()
    expect(await adapter.getSubjectRoles('user-0')).toEqual(['admin'])
  })

  it('revokeRole without a scope removes a grant the replicas have not seen', async () => {
    const cluster = replicaReading('slave')
    const { adapter } = setup(cluster)
    await adapter.saveRole(ADMIN)
    cluster.lagReplicas()
    await adapter.assignRole('user-0', 'admin', 'org-1')

    await adapter.revokeRole('user-0', 'admin')

    cluster.syncReplicas()
    expect(await adapter.getSubjectScopedRoles('user-0')).toEqual([])
  })

  // SECURITY: with no in-place move, the engine read the grants through the cluster, from a replica that had not seen a
  // scoped grant made a moment ago, and then revoked the role with no scope, which took that grant too.
  it('a scope move of an unscoped grant keeps a scoped grant of the role the replicas have not seen', async () => {
    const cluster = replicaReading('slave')
    const { adapter } = setup(cluster)
    await adapter.saveRole(ADMIN)
    await adapter.assignRole('user-0', 'admin')
    cluster.lagReplicas()
    await adapter.assignRole('user-0', 'admin', 'org-1')
    const { IamEngine } = await import('../../../core/engine')

    await new IamEngine({ adapter }).admin.updateAssignmentScope('user-0', 'admin', undefined, 'org-2')

    cluster.syncReplicas()
    expect(await adapter.getSubjectRoles('user-0')).toEqual([])
    expect(await adapter.getSubjectScopedRoles('user-0')).toEqual(
      expect.arrayContaining([
        { role: 'admin', scope: 'org-1' },
        { role: 'admin', scope: 'org-2' },
      ]),
    )
  })

  it('setSubjectAttributes merges into the attributes as last written, not a replica copy', async () => {
    const cluster = replicaReading('slave')
    const { adapter } = setup(cluster)
    cluster.lagReplicas()
    await adapter.setSubjectAttributes('user-0', { suspended: true })

    await adapter.setSubjectAttributes('user-0', { plan: 'pro' })

    cluster.syncReplicas()
    expect(await adapter.getSubjectAttributes('user-0')).toEqual({ plan: 'pro', suspended: true })
  })

  it.each([
    ["scaleReads 'master'", 'master'],
    ['no scaleReads', undefined],
  ] as const)('%s: every read already goes to the master, so none is sent as EVAL', async (_label, scaleReads) => {
    const cluster = replicaReading(scaleReads)
    const { adapter } = setup(cluster)
    await grantAll(adapter)
    await adapter.revokeRole('user-0', 'admin')
    await adapter.setSubjectAttributes('user-0', { plan: 'pro' })

    await adapter.deleteRole('admin')

    // The attribute merge writes in one compare-and-set script; no read is sent as one.
    const merge = "redis.call('SET', KEYS[1], ARGV[3])"
    expect(cluster.evals.filter((script) => !script.includes(merge))).toEqual([])
    expect(cluster.evals.filter((script) => script.includes(merge))).toHaveLength(1)
    expect(await heldAfterRecreate(adapter)).toEqual([])
  })

  it('a Cluster that reads from replicas and has no eval: the write fails rather than trust a replica', async () => {
    const cluster = replicaReading('slave')
    Object.assign(cluster, { eval: undefined })
    const { adapter } = setup(cluster)
    await adapter.saveRole(ADMIN)

    await expect(adapter.assignRole('user-0', 'admin')).rejects.toThrow(/eval/)

    expect(await adapter.getSubjectRoles('user-0')).toEqual([])
  })

  it.each([
    ['SMEMBERS answered with something that is not a list', 'revokeRole', 42],
    ['SMEMBERS answered with a member that is not a string', 'revokeRole', ['admin\0', 7]],
    ['HGETALL answered with a field and no value', 'deleteRole', ['admin']],
    ['HGET answered with a number', 'assignRole', 1],
    ['GET answered with a list', 'setSubjectAttributes', ['{}']],
  ] as const)('a read from the master whose %s: %s rejects', async (_label, call, reply) => {
    const cluster = replicaReading('slave')
    const { adapter } = setup(cluster)
    await adapter.saveRole(ADMIN)
    Object.assign(cluster, { eval: async () => reply })
    const run = {
      assignRole: () => adapter.assignRole('user-0', 'admin'),
      deleteRole: () => adapter.deleteRole('admin'),
      revokeRole: () => adapter.revokeRole('user-0', 'admin'),
      setSubjectAttributes: () => adapter.setSubjectAttributes('user-0', { plan: 'pro' }),
    }[call]

    await expect(run()).rejects.toThrow(/answered/)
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

// The adapter moves a grant itself, in one script: it takes away exactly the grant named, so a scoped grant of the role
// stays when an unscoped one moves, and it learns whether the grant was there on the master.
describe('updateAssignmentScope moves exactly the grant it names', () => {
  it.each([
    ['a client with eval', () => new ScriptingFakeRedis()],
    ['a cluster, in one script on the master', () => new FakeCluster()],
  ] as const)('%s: an unscoped grant moves, and the scoped grants of the role stay', async (_label, client) => {
    const { adapter } = setup(client())
    await adapter.saveRole(ADMIN)
    await adapter.assignRole('user-0', 'admin')
    await adapter.assignRole('user-0', 'admin', 'org-1')

    expect(await adapter.updateAssignmentScope('user-0', 'admin', undefined, 'org-2')).toBe(true)

    expect(await adapter.getSubjectRoles('user-0')).toEqual([])
    expect((await adapter.getSubjectScopedRoles('user-0')).map((g) => g.scope).sort()).toEqual(['org-1', 'org-2'])
    expect(await adapter.updateAssignmentScope('user-0', 'admin', undefined, 'org-3')).toBe(false)
    expect((await adapter.getSubjectScopedRoles('user-0')).map((g) => g.scope).sort()).toEqual(['org-1', 'org-2'])
  })

  it('with eval, the move is one script', async () => {
    const cluster = new FakeCluster()
    const { adapter } = setup(cluster)
    await adapter.saveRole(ADMIN)
    await adapter.assignRole('user-0', 'admin', 'org-1')

    await adapter.updateAssignmentScope('user-0', 'admin', 'org-1', 'org-2')

    expect(cluster.evals.filter((s) => s.includes("redis.call('SADD', KEYS[1], ARGV[1])"))).toHaveLength(1)
    expect(await adapter.getSubjectScopedRoles('user-0')).toEqual([{ role: 'admin', scope: 'org-2' }])
  })

  it('refuses a role that is not stored, and writes nothing', async () => {
    const redis = new ScriptingFakeRedis()
    const { adapter } = setup(redis)
    await adapter.saveRole(ADMIN)
    await adapter.assignRole('user-0', 'admin', 'org-1')
    await redis.hdel('iam:roles', 'admin')

    await expect(adapter.updateAssignmentScope('user-0', 'admin', 'org-1', 'org-2')).rejects.toThrow(
      'IAM_ROLE_NOT_FOUND',
    )
    expect(await redis.smembers('iam:assignments:user-0')).toEqual(['admin\0org-1'])
  })

  it('refuses a role id with half of a surrogate pair, which would land on another role', async () => {
    const { adapter } = setup(new AuthFakeRedis())
    await expect(adapter.updateAssignmentScope('user-0', 'admin\uD800', 'org-1', 'org-2')).rejects.toThrow(
      'IAM_REDIS_ASSIGNMENT_ENCODING_INVALID',
    )
  })
})

// A root adapter at `iam:` sweeps `iam:assignments:*` when it deletes a role. A tenant adapter whose prefix starts with
// that, as `iam:${tenant}:` does for a tenant named `assignments`, keeps every key under it, so the root's deleteRole
// took the tenant's ban of a role with the same id.
describe('a keyPrefix that another adapter would sweep as assignments', () => {
  it.each(['iam:assignments:', 'assignments:', 'iam:assignments:eu:'])('refuses keyPrefix %j', (keyPrefix) => {
    let err: unknown
    try {
      new IamRedisAdapter({ client: new AuthFakeRedis(), keyPrefix })
    } catch (e) {
      err = e
    }
    expect(hasIamErrorCode(err, 'IAM_ENGINE_INVALID_CONFIG') && err.meta.field).toBe('keyPrefix')
  })

  it('CONTROL: a root deleteRole leaves a tenant at iam:tenant1: alone', async () => {
    const client = new AuthFakeRedis()
    const ban = { id: 'banned', name: 'Banned', permissions: [] }
    const tenant = new IamRedisAdapter<string, string, string, string>({ client, keyPrefix: 'iam:tenant1:' })
    const root = new IamRedisAdapter<string, string, string, string>({ client, keyPrefix: 'iam:' })
    await tenant.saveRole(ban)
    await tenant.assignRole('mallory', 'banned')
    await root.saveRole(ban)
    await root.deleteRole('banned')
    expect(await tenant.getSubjectRoles('mallory')).toEqual(['banned'])
  })
})
