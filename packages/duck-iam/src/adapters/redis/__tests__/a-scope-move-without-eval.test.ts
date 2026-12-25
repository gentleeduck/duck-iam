import { describe, expect, it } from 'vitest'
import { IamEngine } from '../../../core/engine/engine'
import type { IamEngineTypes } from '../../../core/engine/engine.types'
import type { AccessControl } from '../../../core/types'
import { type IamRedis, IamRedisAdapter } from '../index'

// The adapter's scope move, without eval or where the server refused EVAL, took the old grant away and then added the
// new one in separate commands. When the add failed, the grant was gone and nothing said so, and for a ban that lifts
// it. A removal reply of '0' as text was taken for proof the grant was held, so the move made a grant nobody had. No
// order of separate commands is safe: added first, taking the add back once the old grant had gone could remove the
// same grant another writer made meanwhile. A move now needs eval, which runs it as one script, and is refused with
// nothing written without it.

const EDITOR: AccessControl.IRole = { id: 'editor', name: 'E', permissions: [{ action: 'edit', resource: 'post' }] }
const BANNED: AccessControl.IRole = { id: 'banned', name: 'B', permissions: [] }
const BAN: AccessControl.IPolicy = {
  algorithm: 'deny-overrides',
  id: 'p-ban',
  name: 'p-ban',
  rules: [
    {
      actions: ['edit'],
      conditions: { all: [{ field: 'action', operator: 'eq', value: 'edit' }] },
      effect: 'deny',
      id: 'ban',
      priority: 100,
      resources: ['post'],
    },
  ],
  targets: { roles: ['banned'] },
}
const POST = { attributes: {}, type: 'post' }
const KEY = 'iam:assignments:alice'

type Hook = (key: string, members: string[]) => Promise<void>

/** A Redis without eval. A hook runs once before the next `SADD` or `SREM` on the subject's grants. */
class PlainRedis implements IamRedis.ILike {
  readonly strings = new Map<string, string>()
  readonly hashes = new Map<string, Map<string, string>>()
  readonly sets = new Map<string, Set<string>>()
  readonly calls: string[] = []
  hooks: { sadd?: Hook; srem?: Hook; srem0?: unknown } = {}

  async get(key: string) {
    return this.strings.get(key) ?? null
  }
  async set(key: string, value: string) {
    this.strings.set(key, value)
    return 'OK'
  }
  async del(...keys: string[]) {
    let n = 0
    for (const key of keys) if (this.strings.delete(key) || this.hashes.delete(key) || this.sets.delete(key)) n++
    return n
  }
  private hash(key: string) {
    if (!this.hashes.has(key)) this.hashes.set(key, new Map())
    return this.hashes.get(key) as Map<string, string>
  }
  members(key: string) {
    if (!this.sets.has(key)) this.sets.set(key, new Set())
    return this.sets.get(key) as Set<string>
  }
  async hset(key: string, field: string, value: string) {
    const created = this.hash(key).has(field) ? 0 : 1
    this.hash(key).set(field, value)
    return created
  }
  async hget(key: string, field: string) {
    return this.hashes.get(key)?.get(field) ?? null
  }
  async hdel(key: string, ...fields: string[]) {
    return fields.filter((f) => this.hash(key).delete(f)).length
  }
  async hkeys(key: string) {
    return [...this.hash(key).keys()]
  }
  async hvals(key: string) {
    return [...this.hash(key).values()]
  }
  async hgetall(key: string) {
    return Object.fromEntries(this.hash(key))
  }
  async smembers(key: string) {
    return [...this.members(key)]
  }
  private async hooked(command: 'sadd' | 'srem', key: string, members: string[]): Promise<void> {
    const hook = this.hooks[command]
    if (hook === undefined || key !== KEY) return
    delete this.hooks[command]
    await hook(key, members)
  }
  async sadd(key: string, ...members: string[]) {
    this.calls.push(`sadd ${members.join(',')}`)
    await this.hooked('sadd', key, members)
    const set = this.members(key)
    return members.filter((m) => !set.has(m) && set.add(m)).length
  }
  async srem(key: string, ...members: string[]) {
    this.calls.push(`srem ${members.join(',')}`)
    await this.hooked('srem', key, members)
    if ('srem0' in this.hooks) return this.hooks.srem0 as number
    return members.filter((m) => this.members(key).delete(m)).length
  }
}

/** The same store with `eval`, which runs the move script at once, as Redis runs a script: nothing else in between. */
class ScriptedRedis extends PlainRedis {
  readonly scripts: string[] = []
  reply: (moved: number) => unknown = (moved) => moved
  async eval(script: string, _numkeys: number, key: string, target: string, ...sources: string[]): Promise<unknown> {
    this.scripts.push(script)
    if (script.includes("redis.call('HSET', policies, id, ARGV[2])")) {
      // The policy save, as the script gives it: KEYS[1] the policies, KEYS[2] the order, then the id and the row.
      const [orderKey, id, raw] = [target, ...sources] as [string, string, string]
      const rows = this.hashes.get(key) ?? new Map<string, string>()
      const places = this.hashes.get(orderKey) ?? new Map<string, string>()
      this.hashes.set(key, rows)
      this.hashes.set(orderKey, places)
      if (!rows.has(id)) places.delete(id)
      let next = places.size + 1
      for (const field of rows.keys()) if (!places.has(field)) places.set(field, String(next++))
      rows.set(id, raw)
      if (!places.has(id)) places.set(id, String(next))
      return 1
    }
    if (!script.includes("redis.call('SADD', KEYS[1], ARGV[1])")) throw new Error(`not the move script: ${script}`)
    const set = this.members(key)
    if (!sources.some((m) => set.has(m))) return this.reply(0)
    if (!(sources.includes(target) && set.has(target))) {
      set.add(target)
      for (const m of sources) if (m !== target) set.delete(m)
    }
    return this.reply(1)
  }
}

async function banned<C extends PlainRedis>(
  redis: C,
): Promise<{ engine: IamEngine; events: IamEngineTypes.IMutationEvent[]; other: IamRedisAdapter }> {
  const adapter = new IamRedisAdapter({ client: redis, keyPrefix: 'iam:' })
  const events: IamEngineTypes.IMutationEvent[] = []
  const engine = new IamEngine({ adapter, hooks: { onMutation: (e) => void events.push(e) }, mode: 'production' })
  await engine.admin.saveRole(EDITOR)
  await engine.admin.saveRole(BANNED)
  await engine.admin.savePolicy(BAN)
  await engine.admin.assignRole('alice', 'editor')
  await engine.admin.assignRole('alice', 'banned', 'org-1')
  expect(await engine.can('alice', 'edit', POST, undefined, 'org-1')).toBe(false)
  events.length = 0
  redis.calls.length = 0
  // A second process on the same store.
  return { engine, events, other: new IamRedisAdapter({ client: redis, keyPrefix: 'iam:' }) }
}

const grants = (redis: PlainRedis) => [...(redis.sets.get(KEY) ?? [])].sort()
const refusedFor = (reason: string) => ({ code: 'IAM_ENGINE_SCOPE_MOVE_FAILED', meta: { reason } })

describe('a Redis scope move without eval', () => {
  it('is refused with nothing written, and the ban holds', async () => {
    const redis = new PlainRedis()
    const { engine, events } = await banned(redis)

    await expect(engine.admin.updateAssignmentScope('alice', 'banned', 'org-1', 'org-2')).rejects.toMatchObject(
      refusedFor('no-eval'),
    )
    expect(redis.calls).toEqual([])
    expect(grants(redis)).toEqual(['banned\0org-1', 'editor\0'])
    expect(await engine.can('alice', 'edit', POST, undefined, 'org-1')).toBe(false)
    expect(events).toEqual([])
  })

  it('is refused when the server refuses EVAL, with the refusal as the cause', async () => {
    const redis = Object.assign(new PlainRedis(), {
      eval: async () => {
        throw new Error("NOPERM User iam has no permissions to run the 'eval' command")
      },
    })
    const { engine } = await banned(redis)

    const refused = await engine.admin.updateAssignmentScope('alice', 'banned', 'org-1', 'org-2').catch((e) => e)
    expect(refused).toMatchObject(refusedFor('no-eval'))
    expect(String((refused as Error).cause)).toContain('NOPERM')
    expect(redis.calls).toEqual([])
    expect(await engine.can('alice', 'edit', POST, undefined, 'org-1')).toBe(false)
  })

  it('is refused before an add that another writer could lose: a grant made meanwhile stays', async () => {
    const redis = new PlainRedis()
    const { engine, other } = await banned(redis)
    // While the move runs, a second process revokes the ban at org-1 and grants it at org-2.
    const meanwhile = async () => {
      await other.revokeRole('alice', 'banned', 'org-1')
      await other.assignRole('alice', 'banned', 'org-2')
    }
    redis.hooks = { srem: meanwhile }

    await engine.admin.updateAssignmentScope('alice', 'banned', 'org-1', 'org-2').catch(() => undefined)
    // Refused before any removal, the second process writes after it.
    if (redis.hooks.srem !== undefined) {
      redis.hooks = {}
      await meanwhile()
    }

    expect(grants(redis)).toEqual(['banned\0org-2', 'editor\0'])
    expect(await engine.can('alice', 'edit', POST, undefined, 'org-2')).toBe(false)
  })

  it('does not take a removal reply of 0 as text for proof the grant was held', async () => {
    const redis = new PlainRedis()
    const { engine } = await banned(redis)
    redis.hooks = { srem0: '0' }

    await engine.admin.updateAssignmentScope('alice', 'editor', 'org-9', 'org-2').catch(() => undefined)

    expect(grants(redis)).toEqual(['banned\0org-1', 'editor\0'])
  })
})

describe('a Redis scope move with eval', () => {
  it('moves a ban in one script, and the ban holds at the new scope', async () => {
    const redis = new ScriptedRedis()
    const { engine, events } = await banned(redis)

    await engine.admin.updateAssignmentScope('alice', 'banned', 'org-1', 'org-2')

    expect(redis.calls).toEqual([])
    expect(grants(redis)).toEqual(['banned\0org-2', 'editor\0'])
    expect(await engine.can('alice', 'edit', POST, undefined, 'org-1')).toBe(true)
    expect(await engine.can('alice', 'edit', POST, undefined, 'org-2')).toBe(false)
    expect(events).toMatchObject([{ type: 'role.scope-changed', fromScope: 'org-1', toScope: 'org-2' }])
  })

  it('keeps a grant at the new scope that another writer made', async () => {
    const redis = new ScriptedRedis()
    const { engine, other } = await banned(redis)

    await Promise.all([
      engine.admin.updateAssignmentScope('alice', 'banned', 'org-1', 'org-2'),
      other.assignRole('alice', 'banned', 'org-2'),
    ])

    expect(grants(redis)).toEqual(['banned\0org-2', 'editor\0'])
    expect(await engine.can('alice', 'edit', POST, undefined, 'org-2')).toBe(false)
  })

  it('writes nothing for a grant the subject does not hold', async () => {
    const redis = new ScriptedRedis()
    const { engine, events } = await banned(redis)

    await engine.admin.updateAssignmentScope('alice', 'editor', 'org-9', 'org-2')

    expect(grants(redis)).toEqual(['banned\0org-1', 'editor\0'])
    expect(events).toEqual([])
  })

  it('sends a script that adds the new grant before it takes the old one away', async () => {
    const redis = new ScriptedRedis()
    const { engine } = await banned(redis)

    await engine.admin.updateAssignmentScope('alice', 'banned', 'org-1', 'org-2')

    // The scripts before it gave the policy its place.
    const script = redis.scripts.find((sent) => !sent.includes('KEYS[2]')) as string
    expect(script.indexOf("'SADD'")).toBeGreaterThan(-1)
    expect(script.indexOf("'SADD'")).toBeLessThan(script.indexOf("'SREM'"))
  })

  it.each([
    ['the number as text', '1'],
    ['nothing', undefined],
    ['a list', [1]],
  ])('takes a reply of %s for a coded failure, not a move', async (_label, reply) => {
    const redis = new ScriptedRedis()
    const { engine } = await banned(redis)
    redis.reply = () => reply

    await expect(engine.admin.updateAssignmentScope('alice', 'banned', 'org-1', 'org-2')).rejects.toMatchObject(
      refusedFor('unread'),
    )
    expect(await engine.can('alice', 'edit', POST, undefined, 'org-2')).toBe(false)
  })
})
