import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { IamEngine } from '../../core/engine'
import { hasIamErrorCode } from '../../core/errors'
import type { AccessControl } from '../../core/types'
import { type IamFile, IamFileAdapter } from '../file'
import { IamMemoryAdapter } from '../memory'
import { type IamRedis, IamRedisAdapter } from '../redis'

// Under policyCombine 'first-applicable' the first policy that applies decides, so the order a store lists policies in
// is part of the decision. JavaScript puts whole-number keys first in an object, JSON.parse too, and so does the
// object ioredis builds from HGETALL; a real Redis answers a large hash in hash-table order besides. So the file and
// Redis adapters listed a policy with id `2024` before one saved earlier, and its allow beat the earlier deny.

const deny: AccessControl.IPolicy = {
  algorithm: 'deny-overrides',
  id: 'deny-drafts',
  name: 'No drafts',
  rules: [
    {
      actions: ['read'],
      conditions: { all: [{ field: 'resource.attributes.draft', operator: 'eq', value: true }] },
      effect: 'deny',
      id: 'd',
      priority: 0,
      resources: ['post'],
    },
  ],
  targets: { actions: ['read'], resources: ['post'] },
}
const allowFor = (id: string): AccessControl.IPolicy => ({
  algorithm: 'deny-overrides',
  id,
  name: 'Readers',
  rules: [{ actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'a', priority: 0, resources: ['*'] }],
})
const DRAFT = { attributes: { draft: true }, id: 'p1', type: 'post' }

/** Whether ann may read the draft, on an engine where the first applicable policy decides. */
async function readsDraft(adapter: ConstructorParameters<typeof IamEngine>[0]['adapter']): Promise<boolean> {
  const engine = new IamEngine({ adapter, cacheTTL: 0, mode: 'development', policyCombine: 'first-applicable' })
  return (await engine.check('ann', 'read', DRAFT)).allowed
}

const ids = async (adapter: { listPolicies(): Promise<AccessControl.IPolicy[]> }) =>
  (await adapter.listPolicies()).map((p) => p.id)

let warn: ReturnType<typeof vi.spyOn>
beforeEach(() => {
  warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
})
afterEach(() => {
  warn.mockRestore()
})

/** One file on a fake disk; each `driver()` is a separate copy, as another process has. */
function fileDisk(initial?: string) {
  const files = new Map<string, string>()
  if (initial !== undefined) files.set('/data/iam.json', initial)
  const missing = (): never => {
    throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
  }
  const driver = (): IamFile.IFS => ({
    async mkdir() {
      throw Object.assign(new Error('EEXIST'), { code: 'EEXIST' })
    },
    async readFile(path: string) {
      return files.get(path) ?? missing()
    },
    async rename(from: string, to: string) {
      files.set(to, files.get(from) ?? missing())
      files.delete(from)
    },
    async writeFile(path: string, data: string) {
      files.set(path, data)
    },
  })
  const open = () => new IamFileAdapter({ fs: driver(), path: '/data/iam.json', rootDir: '/data' })
  const raw = (): Record<string, unknown> => JSON.parse(files.get('/data/iam.json') ?? '{}')
  return { files, open, raw }
}

describe('the file adapter lists policies in the order they were saved', () => {
  it('lists a deny saved first before a whole-number allow saved after it, also once read again', async () => {
    const disk = fileDisk()
    const adapter = disk.open()
    await adapter.savePolicy(deny)
    await adapter.savePolicy(allowFor('2024'))

    expect(await ids(adapter)).toEqual(['deny-drafts', '2024'])
    expect(await ids(disk.open())).toEqual(['deny-drafts', '2024'])
    expect(await readsDraft(disk.open())).toBe(false)
  })

  it('keeps a policy saved again in its place, and puts one deleted and saved again last', async () => {
    const disk = fileDisk()
    const adapter = disk.open()
    for (const id of ['7', 'b', '3', 'a']) await adapter.savePolicy(allowFor(id))
    await adapter.savePolicy({ ...allowFor('b'), name: 'Renamed' })
    expect(await ids(adapter)).toEqual(['7', 'b', '3', 'a'])

    await adapter.deletePolicy('7')
    await adapter.savePolicy(allowFor('7'))
    expect(await ids(disk.open())).toEqual(['b', '3', 'a', '7'])
  })

  it('lists a 6.0.0 store as 6.0.0 did, and adds a new policy after it', async () => {
    const disk = fileDisk(JSON.stringify({ policies: { 'deny-drafts': deny, '2024': allowFor('2024') } }))
    const adapter = disk.open()
    expect(await ids(adapter)).toEqual(['2024', 'deny-drafts'])

    await adapter.savePolicy(allowFor('10'))

    expect(await ids(disk.open())).toEqual(['2024', 'deny-drafts', '10'])
  })

  it('writes the order only when the keys alone would not keep it', async () => {
    const disk = fileDisk()
    const adapter = disk.open()
    await adapter.savePolicy(deny)
    await adapter.savePolicy(allowFor('readers'))
    expect(Object.keys(disk.raw())).not.toContain('policyOrder')

    await adapter.savePolicy(allowFor('2024'))
    expect(disk.raw().policyOrder).toEqual(['deny-drafts', 'readers', '2024'])
  })

  it('skips an id the order names but the store lacks, or names twice, and lists one it leaves out after the rest', async () => {
    const disk = fileDisk(
      JSON.stringify({
        policies: { '5': allowFor('5'), x: allowFor('x'), y: allowFor('y') },
        policyOrder: ['y', 'gone', 'y', '5'],
      }),
    )
    expect(await ids(disk.open())).toEqual(['y', '5', 'x'])
  })

  it.each([['not a list'], [['a', 3]], [{ 0: 'a' }]])(
    'refuses to read an order that is not a list of ids: %j',
    async (bad) => {
      const disk = fileDisk(JSON.stringify({ policies: { a: allowFor('a') }, policyOrder: bad }))
      const err = await disk
        .open()
        .listPolicies()
        .then(
          () => undefined,
          (e: unknown) => e,
        )
      expect(hasIamErrorCode(err, 'IAM_FILE_STORE_FIELD_INVALID') && Reflect.get(Object(err).meta, 'field')).toBe(
        'policyOrder',
      )
    },
  )
})

/**
 * The hash commands of a Redis double. `hashTable` answers HGETALL, HKEYS and HVALS in an order of its own, as a real
 * server does for a hash too large for a listpack; the reply always becomes a plain object, as ioredis makes it.
 * `scripting` gives it `eval`, which runs the adapter's scripts in one step, as Redis runs a script. `replicas` makes
 * it an ioredis `Cluster` whose `scaleReads` sends read-only commands to a replica, which answers from the state of
 * `lag()` until `sync()`; `eval` goes to the master.
 */
function redisDouble(opts: { hashTable?: boolean; scripting?: boolean; replicas?: boolean } = {}) {
  type Hashes = Map<string, Map<string, string>>
  const hashes: Hashes = new Map()
  let behind: Hashes | null = null
  let failPlace = false
  const placeFails = () => {
    if (!failPlace) return
    failPlace = false
    throw new Error('connection lost')
  }
  const reads = (): Hashes => behind ?? hashes
  const order = (h: Map<string, string>) => {
    const fields = [...h.keys()]
    return opts.hashTable
      ? fields.sort((a, b) => (a.split('').reverse().join('') < b.split('').reverse().join('') ? -1 : 1))
      : fields
  }
  const write = (key: string, field: string, value: string): number => {
    const h = hashes.get(key) ?? new Map<string, string>()
    hashes.set(key, h)
    const created = !h.has(field)
    h.set(field, value)
    return created ? 1 : 0
  }
  /** The place script as its Lua reads: ARGV[1] the id, ARGV[2] '1' when the row is new, ARGV[3..] stored ids. */
  const place = (key: string, [id, created, ...listed]: string[]): number => {
    placeFails()
    const h = hashes.get(key) ?? new Map<string, string>()
    let next = 1
    for (const held of h.values()) {
      const at = Number(held)
      if (Number.isSafeInteger(at) && at >= next) next = at + 1
    }
    for (const legacy of listed) if (!h.has(legacy)) write(key, legacy, String(next++))
    if (created === '1' || !hashes.get(key)?.has(id ?? '')) write(key, id ?? '', String(next))
    return 1
  }
  const client: IamRedis.ILike & { isCluster?: boolean; options?: object } = {
    async del(...keys: string[]) {
      let n = 0
      for (const k of keys) if (hashes.delete(k)) n++
      return n
    },
    async get() {
      return null
    },
    async hdel(key: string, ...fields: string[]) {
      let n = 0
      for (const f of fields) if (hashes.get(key)?.delete(f)) n++
      return n
    },
    async hget(key: string, field: string) {
      return reads().get(key)?.get(field) ?? null
    },
    async hgetall(key: string) {
      const h = reads().get(key) ?? new Map<string, string>()
      const out: Record<string, string> = {}
      for (const f of order(h)) out[f] = h.get(f) ?? ''
      return out
    },
    async hkeys(key: string) {
      return order(reads().get(key) ?? new Map())
    },
    async hset(key: string, field: string, value: string) {
      if (key === 'policy-order') placeFails()
      return write(key, field, value)
    },
    async hvals(key: string) {
      const h = reads().get(key) ?? new Map<string, string>()
      return order(h).map((f) => h.get(f) ?? '')
    },
    async sadd() {
      return 0
    },
    async set() {
      return 'OK'
    },
    async smembers() {
      return []
    },
    async srem() {
      return 0
    },
  }
  if (opts.scripting) {
    client.eval = async (script: string, numkeys: number, key: string, ...args: string[]) => {
      if (numkeys !== 1) throw new Error(`this double runs one-key scripts only: ${script}`)
      if (script.includes("'HEXISTS'")) return place(key, args)
      const h = hashes.get(key) ?? new Map<string, string>()
      if (script.includes("'HKEYS'")) return order(h)
      if (script.includes("'HGETALL'")) return order(h).flatMap((f) => [f, h.get(f) ?? ''])
      if (script.includes("'HGET'")) return h.get(args[0] ?? '') ?? null
      throw new Error(`this double does not run ${script}`)
    }
  }
  if (opts.replicas) {
    client.isCluster = true
    client.options = { scaleReads: 'slave' }
  }
  const lag = () => {
    behind = new Map([...hashes].map(([k, h]) => [k, new Map(h)]))
  }
  const sync = () => {
    behind = null
  }
  /** The next write of a place fails, as when the connection drops after the row was written. */
  const failPlaceOnce = () => {
    failPlace = true
  }
  return { client, failPlaceOnce, hashes, lag, sync }
}

describe('the Redis adapter lists policies in the order they were saved', () => {
  it.each([
    ['as ioredis builds the reply', false],
    ['when the server answers in hash-table order', true],
  ])('lists a deny saved first before a whole-number allow saved after it, %s', async (_how, hashTable) => {
    const redis = redisDouble({ hashTable })
    const adapter = new IamRedisAdapter({ client: redis.client })
    await adapter.savePolicy(deny)
    await adapter.savePolicy(allowFor('2024'))
    await adapter.savePolicy(allowFor('readers'))

    expect(await ids(adapter)).toEqual(['deny-drafts', '2024', 'readers'])
    expect(await readsDraft(new IamRedisAdapter({ client: redis.client }))).toBe(false)
  })

  it('keeps a policy saved again in its place, and puts one deleted and saved again last', async () => {
    const redis = redisDouble()
    const adapter = new IamRedisAdapter({ client: redis.client })
    for (const id of ['7', 'b', '3', 'a']) await adapter.savePolicy(allowFor(id))
    await adapter.savePolicy({ ...allowFor('b'), name: 'Renamed' })
    expect(await ids(adapter)).toEqual(['7', 'b', '3', 'a'])

    await adapter.deletePolicy('7')
    await adapter.savePolicy(allowFor('7'))
    expect(await ids(adapter)).toEqual(['b', '3', 'a', '7'])
    expect([...(redis.hashes.get('policy-order')?.keys() ?? [])].sort()).toEqual(['3', '7', 'a', 'b'])
  })

  it('lists 6.0.0 data as 6.0.0 did, and a first save keeps it so and adds the new policy last', async () => {
    const redis = redisDouble()
    await redis.client.hset('policies', 'deny-drafts', JSON.stringify(deny))
    await redis.client.hset('policies', '2024', JSON.stringify(allowFor('2024')))
    const adapter = new IamRedisAdapter({ client: redis.client })
    expect(await ids(adapter)).toEqual(['2024', 'deny-drafts'])

    await adapter.savePolicy(allowFor('10'))
    expect(await ids(adapter)).toEqual(['2024', 'deny-drafts', '10'])
  })

  it('keeps a 6.0.0 policy saved again in the place 6.0.0 listed it', async () => {
    const redis = redisDouble()
    for (const p of [allowFor('a'), allowFor('5'), allowFor('b')]) {
      await redis.client.hset('policies', p.id, JSON.stringify(p))
    }
    const adapter = new IamRedisAdapter({ client: redis.client })
    await adapter.savePolicy({ ...allowFor('a'), name: 'Renamed' })
    expect(await ids(adapter)).toEqual(['5', 'a', 'b'])
  })

  it('lists a policy a 6.0.0 node saved after the others, after them', async () => {
    const redis = redisDouble()
    const adapter = new IamRedisAdapter({ client: redis.client })
    await adapter.savePolicy(allowFor('b'))
    await redis.client.hset('policies', '1', JSON.stringify(allowFor('1')))
    expect(await ids(adapter)).toEqual(['b', '1'])
  })

  it.each([
    ['with eval', true],
    ['without eval', false],
  ])('gives a policy re-created after its place was left behind the last place, %s', async (_how, scripting) => {
    const redis = redisDouble({ scripting })
    const adapter = new IamRedisAdapter({ client: redis.client })
    await adapter.savePolicy(allowFor('a'))
    await adapter.savePolicy(allowFor('b'))
    // Its row went and its place stayed: a 6.0.0 node deleted it, or the delete failed between the two.
    await redis.client.hdel('policies', 'a')
    await adapter.savePolicy(allowFor('a'))
    expect(await ids(adapter)).toEqual(['b', 'a'])
  })

  it.each([
    ['with eval', true],
    ['without eval', false],
  ])(
    'puts a policy re-created over a place left behind last, when its first save failed at the place, %s',
    async (_how, scripting) => {
      const redis = redisDouble({ scripting })
      const adapter = new IamRedisAdapter({ client: redis.client })
      await adapter.savePolicy(allowFor('a'))
      await adapter.savePolicy(allowFor('b'))
      await redis.client.hdel('policies', 'a')
      redis.failPlaceOnce()
      await expect(adapter.savePolicy(allowFor('a'))).rejects.toThrow('connection lost')
      // Written and not placed, it lists last; the save sent again places it there.
      expect(await ids(adapter)).toEqual(['b', 'a'])
      await adapter.savePolicy(allowFor('a'))
      expect(await ids(adapter)).toEqual(['b', 'a'])
    },
  )

  it.each([
    ['with eval', true],
    ['without eval', false],
  ])('places a stored policy that has no place before the new one, %s', async (_how, scripting) => {
    const redis = redisDouble({ scripting })
    const adapter = new IamRedisAdapter({ client: redis.client })
    await adapter.savePolicy(allowFor('b'))
    // A 6.0.0 node saves `1` after the order exists, and gives it no place.
    await redis.client.hset('policies', '1', JSON.stringify(allowFor('1')))
    await adapter.savePolicy(allowFor('c'))
    expect(await ids(adapter)).toEqual(['b', '1', 'c'])
    expect(redis.hashes.get('policy-order')?.has('1')).toBe(true)
  })

  it('gives two policies saved at once by two writers a place each', async () => {
    const redis = redisDouble({ scripting: true })
    const one = new IamRedisAdapter({ client: redis.client })
    const two = new IamRedisAdapter({ client: redis.client })
    await one.savePolicy(deny)
    await Promise.all([one.savePolicy(allowFor('b')), two.savePolicy(allowFor('7'))])
    const places = [...(redis.hashes.get('policy-order')?.values() ?? [])]
    expect(new Set(places).size).toBe(3)
    expect((await ids(one))[0]).toBe('deny-drafts')
  })

  it('gives two policies saved at once through one adapter without eval a place each', async () => {
    const redis = redisDouble()
    const adapter = new IamRedisAdapter({ client: redis.client })
    await adapter.savePolicy(deny)
    await Promise.all([adapter.savePolicy(allowFor('b')), adapter.savePolicy(allowFor('7'))])
    expect(await ids(adapter)).toEqual(['deny-drafts', 'b', '7'])
  })

  it('places a policy from the master, not from a replica that is behind', async () => {
    const redis = redisDouble({ replicas: true, scripting: true })
    const adapter = new IamRedisAdapter({ client: redis.client })
    await adapter.savePolicy(deny)
    redis.lag()
    await adapter.savePolicy(allowFor('b'))
    await adapter.savePolicy(allowFor('7'))
    redis.sync()
    expect(await ids(adapter)).toEqual(['deny-drafts', 'b', '7'])
  })

  it('refuses a save on a client that reads from replicas and has no eval, before it writes the row', async () => {
    const redis = redisDouble({ replicas: true })
    const adapter = new IamRedisAdapter({ client: redis.client })
    await expect(adapter.savePolicy(allowFor('b'))).rejects.toThrow(/reads from replicas/)
    expect(redis.hashes.get('policies')?.has('b') ?? false).toBe(false)
  })

  it('refuses to read a place in the order that is not a number', async () => {
    const redis = redisDouble()
    const adapter = new IamRedisAdapter({ client: redis.client, onPolicyError: () => {} })
    await adapter.savePolicy(allowFor('a'))
    await redis.client.hset('policy-order', 'a', 'first')
    const err = await adapter.listPolicies().then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_UNREADABLE_POLICY')).toBe(true)
  })
})

describe('the memory adapter', () => {
  it('control: lists policies in the order they were saved', async () => {
    const adapter = new IamMemoryAdapter()
    await adapter.savePolicy(deny)
    await adapter.savePolicy(allowFor('2024'))
    expect(await ids(adapter)).toEqual(['deny-drafts', '2024'])
    expect(await readsDraft(adapter)).toBe(false)
  })
})
