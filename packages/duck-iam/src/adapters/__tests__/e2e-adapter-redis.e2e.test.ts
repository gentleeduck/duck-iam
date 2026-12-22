/**
 * E2E: `IamRedisAdapter` on a real `valkey/valkey:9-alpine` and ioredis, covering what the in-repo fake cannot: how a real
 * client materialises `HGETALL`, two connections writing at once, ioredis's own `keyPrefix`, and a Cluster of three
 * masters with a replica each, read from its masters and from replicas that are behind. Starts and removes its own
 * containers.
 */
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { connect } from 'node:net'
import { promisify } from 'node:util'
import Redis, { Cluster, type ClusterOptions, type NatMap } from 'ioredis'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { IamEngine } from '../../core/engine'
import type { AccessControl } from '../../core/types'
import { dockerIsUp as sharedDockerIsUp } from '../../test/e2e-env'
import { runAdapterCompliance } from '../__compliance__/compliance'
import { OPTIONAL_SUPPORT } from '../__compliance__/optional-support'
import { IamMemoryAdapter } from '../memory'
import { type IamRedis, IamRedisAdapter } from '../redis'

// The shared matrix sets no per-case timeout, and a real container round trip can exceed vitest's 5s default.
// 30s is still a bound: a CRUD round trip that needs longer is hung, not slow.
vi.setConfig({ testTimeout: 30_000 })

const exec = promisify(execFile)

/** The adapter separates role from scope with a NUL; source stays plain ASCII. */
const NUL = String.fromCharCode(0)

async function docker(args: string[], timeout = 60_000): Promise<string> {
  const { stdout } = await exec('docker', args, { encoding: 'utf8', timeout })
  return stdout.trim()
}

/** The shared probe from `src/test/e2e-env.ts`: one budget, so a busy daemon is not mistaken for an absent one. */
const dockerIsUp = sharedDockerIsUp

async function waitFor(what: string, probe: () => Promise<boolean>, budgetMs = 60_000): Promise<void> {
  const deadline = Date.now() + budgetMs
  while (Date.now() < deadline) {
    if (await probe()) return
    await new Promise((r) => setTimeout(r, 200))
  }
  throw new Error(`${what} was not ready within ${budgetMs}ms`)
}

const CONTAINER = `duck-iam-adapterconf-redis-${randomBytes(4).toString('hex')}`

async function startRedis(): Promise<number> {
  await docker([
    'run',
    '-d',
    '--name',
    CONTAINER,
    '--label',
    'duck-iam-e2e-owned',
    '-p',
    '0:6379',
    'valkey/valkey:9-alpine',
  ])
  await waitFor(`${CONTAINER} answering PING`, async () => {
    try {
      const out = await docker(['exec', CONTAINER, 'valkey-cli', 'PING'], 10_000)
      return out.includes('PONG')
    } catch {
      return false
    }
  })
  const port = await publishedPort(CONTAINER, 6379)
  await waitFor(`127.0.0.1:${port}`, () => accepts(port))
  return port
}

/** The host port docker gave `containerPort` of `container`. */
async function publishedPort(container: string, containerPort: number): Promise<number> {
  const published = await docker(['port', container, String(containerPort)])
  const port = Number(published.split('\n')[0]?.split(':').pop())
  if (!Number.isInteger(port) || port <= 0) throw new Error(`no published port: ${published}`)
  return port
}

/** Whether 127.0.0.1:`port` takes a connection; docker's forwarding comes up after the server inside does. */
async function accepts(port: number): Promise<boolean> {
  return await new Promise<boolean>((resolve) => {
    const socket = connect({ host: '127.0.0.1', port })
    const done = (ok: boolean) => {
      socket.destroy()
      resolve(ok)
    }
    socket.once('connect', () => done(true))
    socket.once('error', () => done(false))
    socket.setTimeout(1_000, () => done(false))
  })
}

const CLUSTER_CONTAINER = `duck-iam-adapterconf-redis-cluster-${randomBytes(4).toString('hex')}`
/**
 * The ports of the six nodes in the container: three masters and a replica of each. Each is published on a free port,
 * and `natMap` points ioredis there.
 */
const CLUSTER_PORTS = [7000, 7001, 7002, 7003, 7004, 7005]

/** Runs `valkey-cli` in the cluster's container. */
function clusterCli(...args: string[]): Promise<string> {
  return docker(['exec', CLUSTER_CONTAINER, 'valkey-cli', ...args], 30_000)
}

/** The container ports of the nodes that are replicas. */
async function clusterReplicaPorts(): Promise<number[]> {
  const replicas: number[] = []
  for (const port of CLUSTER_PORTS) {
    if ((await clusterCli('-p', String(port), 'ROLE')).split('\n')[0] === 'slave') replicas.push(port)
  }
  return replicas
}

/** Waits until every replica's link to its master is `up` or `down`. */
async function replicaLinks(state: 'up' | 'down', replicas: number[]): Promise<void> {
  for (const port of replicas) {
    await waitFor(`replica ${port} with its master link ${state}`, async () =>
      (await clusterCli('-p', String(port), 'INFO', 'replication')).includes(`master_link_status:${state}`),
    )
  }
}

/**
 * Cuts every replica off its master with a wrong `masterauth`. A replica keeps answering reads from what it had, so it
 * stays behind every write until the returned function lets it catch up.
 */
async function holdReplicasBehind(): Promise<() => Promise<void>> {
  const replicas = await clusterReplicaPorts()
  for (const port of replicas) {
    await clusterCli('-p', String(port), 'CONFIG', 'SET', 'masterauth', 'wrong-on-purpose')
    await clusterCli('-p', String(port), 'CLIENT', 'KILL', 'TYPE', 'master')
  }
  await replicaLinks('down', replicas)
  return async () => {
    for (const port of replicas) await clusterCli('-p', String(port), 'CONFIG', 'SET', 'masterauth', '')
    await replicaLinks('up', replicas)
  }
}

/** Starts a Cluster of three masters with a replica each, in one container, and answers the `natMap` that reaches them. */
async function startCluster(): Promise<NatMap> {
  const servers = CLUSTER_PORTS.map(
    (port) =>
      `valkey-server --port ${port} --cluster-enabled yes --cluster-config-file nodes-${port}.conf ` +
      `--cluster-announce-ip 127.0.0.1 --save '' --appendonly no --protected-mode no --daemonize yes`,
  )
  await docker([
    'run',
    '-d',
    '--name',
    CLUSTER_CONTAINER,
    '--label',
    'duck-iam-e2e-owned',
    ...CLUSTER_PORTS.flatMap((port) => ['-p', `127.0.0.1::${port}`]),
    'valkey/valkey:9-alpine',
    'sh',
    '-c',
    `${servers.join(' && ')} && exec tail -f /dev/null`,
  ])
  for (const port of CLUSTER_PORTS) {
    await waitFor(`${CLUSTER_CONTAINER}:${port} answering PING`, async () =>
      (await clusterCli('-p', String(port), 'PING').catch(() => '')).includes('PONG'),
    )
  }
  const nodes = CLUSTER_PORTS.map((port) => `127.0.0.1:${port}`)
  await clusterCli('--cluster', 'create', ...nodes, '--cluster-replicas', '1', '--cluster-yes')
  for (const port of CLUSTER_PORTS) {
    await waitFor(`${CLUSTER_CONTAINER}:${port} reporting cluster_state:ok`, async () =>
      (await clusterCli('-p', String(port), 'CLUSTER', 'INFO').catch(() => '')).includes('cluster_state:ok'),
    )
  }
  const replicas = await clusterReplicaPorts()
  if (replicas.length !== 3) throw new Error(`expected three replicas, found ${replicas.length}`)
  await replicaLinks('up', replicas)
  // A node lists a replica in `CLUSTER SLOTS` once it has heard that the replica synced, some seconds after its link is
  // up. A client that asks before then knows no replica, and sends to a master every read meant for one.
  for (const port of CLUSTER_PORTS) {
    await waitFor(`${CLUSTER_CONTAINER}:${port} listing every node in CLUSTER SLOTS`, async () => {
      const listed = (await clusterCli('-p', String(port), 'CLUSTER', 'SLOTS').catch(() => '')).split('\n')
      return CLUSTER_PORTS.every((node) => listed.includes(String(node)))
    })
  }
  const natMap: NatMap = {}
  for (const port of CLUSTER_PORTS) {
    const hostPort = await publishedPort(CLUSTER_CONTAINER, port)
    await waitFor(`127.0.0.1:${hostPort}`, () => accepts(hostPort))
    natMap[`127.0.0.1:${port}`] = { host: '127.0.0.1', port: hostPort }
  }
  return natMap
}

const DOCKER_UP = await dockerIsUp()
let bootError: string | undefined
let PORT: number | undefined
let clusterBootError: string | undefined
let CLUSTER_NAT: NatMap | undefined
if (DOCKER_UP) {
  try {
    PORT = await startRedis()
  } catch (err) {
    bootError = err instanceof Error ? err.message : String(err)
  }
  try {
    CLUSTER_NAT = await startCluster()
  } catch (err) {
    clusterBootError = err instanceof Error ? err.message : String(err)
  }
}

const clients: Array<Redis | Cluster> = []

/** A real ioredis connection with its own options, `keyPrefix` among them, passed to the adapter as it is. */
function ioredisClient(port: number, options: { keyPrefix?: string } = {}): Redis {
  const redis = new Redis(port, '127.0.0.1', { ...options, lazyConnect: false, maxRetriesPerRequest: 2 })
  clients.push(redis)
  return redis
}

/** A real ioredis `Cluster` over the six nodes, reached through `natMap`. */
function clusterClient(options: ClusterOptions = {}): Cluster {
  const natMap = CLUSTER_NAT as Record<string, { host: string; port: number }>
  const cluster = new Cluster(Object.values(natMap), { ...options, natMap })
  clients.push(cluster)
  return cluster
}

/**
 * A real ioredis connection, exposed through the adapter's minimal `ILike` surface.
 * NOTE: spelled out rather than passed through, so the compiler checks the structural match without a cast.
 */
function realClient(port: number): IamRedis.ILike & { raw: Redis } {
  const redis = new Redis(port, '127.0.0.1', { lazyConnect: false, maxRetriesPerRequest: 2 })
  clients.push(redis)
  return {
    del: (...keys: string[]) => redis.del(...keys),
    eval: (script: string, numkeys: number, ...rest: string[]) => redis.eval(script, numkeys, ...rest),
    get: (key: string) => redis.get(key),
    hdel: (key: string, ...fields: string[]) => redis.hdel(key, ...fields),
    hget: (key: string, field: string) => redis.hget(key, field),
    hgetall: (key: string) => redis.hgetall(key),
    hkeys: (key: string) => redis.hkeys(key),
    hset: (key: string, field: string, value: string) => redis.hset(key, field, value),
    hvals: (key: string) => redis.hvals(key),
    // Optional on `ILike`, but `deleteRole` uses it to find grants naming the role;
    // omitting it would test the degraded path.
    keys: (pattern: string) => redis.keys(pattern),
    raw: redis,
    sadd: (key: string, ...members: string[]) => redis.sadd(key, ...members),
    set: (key: string, value: string) => redis.set(key, value),
    smembers: (key: string) => redis.smembers(key),
    srem: (key: string, ...members: string[]) => redis.srem(key, ...members),
  }
}

afterAll(async () => {
  await Promise.all(clients.map((c) => c.quit().catch(() => undefined)))
  if (DOCKER_UP) await docker(['rm', '-f', '-v', CONTAINER]).catch(() => '')
  if (DOCKER_UP) await docker(['rm', '-f', '-v', CLUSTER_CONTAINER]).catch(() => '')
})

describe('E2E harness reachability (redis)', () => {
  it('starts a Redis server whenever docker is available', () => {
    // Guard against a skipped suite passing vacuously. CI provisions the backend up front, so there it is required.
    if (process.env.CI) {
      expect(bootError, 'the container failed to start in CI, where it is provisioned').toBeUndefined()
      expect(PORT, 'no redis in CI, where the workflow provisions one - the suite skipped').toBeDefined()
      return
    }
    if (!DOCKER_UP) {
      expect(PORT, 'docker is down, so no redis is expected').toBeUndefined()
      return
    }
    expect(bootError, 'docker is up but the redis container failed to start').toBeUndefined()
    expect(PORT, 'docker is up but no redis was provisioned - the suite would have skipped').toBeDefined()
  })

  it('starts a Redis Cluster whenever docker is available', () => {
    if (!process.env.CI && !DOCKER_UP) {
      expect(CLUSTER_NAT, 'docker is down, so no cluster is expected').toBeUndefined()
      return
    }
    expect(clusterBootError, 'the cluster container failed to start').toBeUndefined()
    expect(CLUSTER_NAT, 'no cluster was provisioned - its suites would have skipped').toBeDefined()
  })
})

// ---------------------------------------------------------------------------
// The shared matrix, against the real server.
// ---------------------------------------------------------------------------
if (PORT !== undefined) {
  const shared = realClient(PORT)
  let n = 0
  runAdapterCompliance(
    'IamRedisAdapter @ real Redis',
    async () => {
      // A fresh key prefix per call gives an empty adapter and proves it never reaches outside its namespace.
      n += 1
      return new IamRedisAdapter<string, string, string, string>({ client: shared, keyPrefix: `c${n}:` })
    },
    { supports: OPTIONAL_SUPPORT.IamRedisAdapter },
  )
}

// The same matrix through ioredis as an app passes it: a client with its own keyPrefix, and a Cluster with one.
if (PORT !== undefined) {
  const own = ioredisClient(PORT, { keyPrefix: 'own:' })
  let n = 0
  runAdapterCompliance(
    'IamRedisAdapter @ real Redis, through ioredis with its own keyPrefix',
    async () => {
      n += 1
      return new IamRedisAdapter<string, string, string, string>({ client: own, keyPrefix: `o${n}:` })
    },
    { supports: OPTIONAL_SUPPORT.IamRedisAdapter },
  )
}
if (CLUSTER_NAT !== undefined) {
  const cluster = clusterClient({ keyPrefix: 'own:' })
  let n = 0
  runAdapterCompliance(
    'IamRedisAdapter @ real Redis Cluster, through ioredis with its own keyPrefix',
    async () => {
      n += 1
      return new IamRedisAdapter<string, string, string, string>({ client: cluster, keyPrefix: `k${n}:` })
    },
    { supports: OPTIONAL_SUPPORT.IamRedisAdapter },
  )
}

const suite = PORT !== undefined ? describe : describe.skip

suite('IamRedisAdapter against a real server', () => {
  let client: IamRedis.ILike & { raw: Redis }
  let adapter: IamRedisAdapter<string, string, string, string>
  let prefix = ''
  let round = 0

  beforeAll(() => {
    client = realClient(PORT as number)
  })

  /** Fresh namespace per case; nothing here depends on another case's keys. */
  function reset(): void {
    round += 1
    prefix = `t${round}:`
    adapter = new IamRedisAdapter<string, string, string, string>({ client, keyPrefix: prefix })
  }

  describe('how a real client materialises a hash', () => {
    it('a role stored under the id __proto__ survives listRoles, not only getRole', async () => {
      reset()
      await adapter.saveRole({ id: '__proto__', name: 'P', permissions: [] })
      // `getRole` is an HGET and cannot lose it.
      expect((await adapter.getRole('__proto__'))?.id).toBe('__proto__')
      // INFO: `listRoles` is HGETALL; clients build the result with `out[field] = value`, which for `__proto__`
      // hits the inherited setter and drops the row.
      expect((await adapter.listRoles()).map((r) => r.id)).toEqual(['__proto__'])
    })

    it('a policy stored under the id __proto__ survives listPolicies', async () => {
      reset()
      await adapter.savePolicy({ algorithm: 'deny-overrides', id: '__proto__', name: 'P', rules: [] })
      expect((await adapter.getPolicy('__proto__'))?.id).toBe('__proto__')
      expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(['__proto__'])
    })

    it('listRoles and getRole agree for every id the write accepted', async () => {
      reset()
      const ids = ['plain', 'a:b', 'a@b', 'a/b', 'a\nb', 'ロール-✓', 'role-🚀', '__proto__', 'constructor']
      const accepted: string[] = []
      for (const id of ids) {
        const ok = await adapter.saveRole({ id, name: `n-${id}`, permissions: [] }).then(
          () => true,
          () => false,
        )
        if (ok) accepted.push(id)
      }
      const listed = (await adapter.listRoles()).map((r) => r.id).sort()
      expect(listed).toEqual([...accepted].sort())
    })
  })

  describe('ids that collide with the assignment encoding', () => {
    it.each([
      ['a colon', 'a:b'],
      ['an at sign', 'a@b'],
      ['a slash', 'a/b'],
      ['a newline', 'a\nb'],
      ['a space', 'a b'],
      ['unicode', 'ロール-✓'],
      ['an emoji', 'role-🚀'],
      ['four thousand characters', `r-${'x'.repeat(4000)}`],
    ])('round-trips or refuses a role id containing %s', async (_label, id) => {
      reset()
      const refusal = await adapter.saveRole({ id, name: `n-${id}`, permissions: [] }).then(
        () => null,
        (err: unknown) => String(err),
      )
      if (refusal !== null) {
        expect(await adapter.getRole(id).catch(() => null)).toBeNull()
        return
      }
      expect((await adapter.getRole(id))?.id).toBe(id)
      await adapter.assignRole('u1', id)
      expect(await adapter.getSubjectRoles('u1')).toEqual([id])
      await adapter.revokeRole('u1', id)
      expect(await adapter.getSubjectRoles('u1')).toEqual([])
    })

    it('a role id holding a NUL byte is refused by the write, not only by the grant', async () => {
      reset()
      const id = `a${NUL}b`
      // NUL is the assignment member separator, so `assignRole` refuses it;
      // `saveRole` must not accept an id that can then never be granted.
      const saved = await adapter.saveRole({ id, name: 'N', permissions: [] }).then(
        () => true,
        () => false,
      )
      const granted = await adapter.assignRole('u1', id).then(
        () => true,
        () => false,
      )
      expect(
        saved && !granted,
        'saveRole accepted an id that assignRole then refused - the store holds an ungrantable role',
      ).toBe(false)
    })

    it('a scope holding a NUL byte cannot forge a different grant', async () => {
      reset()
      await adapter.saveRole({ id: 'editor', name: 'E', permissions: [] })
      await expect(adapter.assignRole('u1', 'editor', `org${NUL}1`)).rejects.toMatchObject({
        code: 'IAM_REDIS_ASSIGNMENT_ENCODING_INVALID',
      })
      expect(await adapter.getSubjectRoles('u1')).toEqual([])
      expect(await adapter.getSubjectScopedRoles('u1')).toEqual([])
    })
  })

  describe('corrupt values must not read as absent', () => {
    it('an attributes blob holding JSON null throws rather than answering {}', async () => {
      reset()
      await client.set(`${prefix}attrs:u1`, 'null')
      // SECURITY: `{}` here would retire every deny rule that tests an attribute.
      await expect(adapter.getSubjectAttributes('u1')).rejects.toThrow('IAM_ATTRIBUTES_CORRUPT')
    })

    it('an attributes blob holding a JSON array throws', async () => {
      reset()
      await client.set(`${prefix}attrs:u1`, '[1,2]')
      await expect(adapter.getSubjectAttributes('u1')).rejects.toThrow('IAM_ATTRIBUTES_CORRUPT')
    })

    it('an attributes blob that is not JSON at all throws', async () => {
      reset()
      await client.set(`${prefix}attrs:u1`, 'not json')
      await expect(adapter.getSubjectAttributes('u1')).rejects.toThrow('IAM_ATTRIBUTES_CORRUPT')
    })

    it('a stored __proto__ attribute key is refused, not read past', async () => {
      reset()
      await client.set(`${prefix}attrs:u1`, JSON.stringify(JSON.parse('{"__proto__":{"tier":"gold"},"team":"A"}')))
      // SECURITY: a `__proto__` key means corruption or an attack, so the whole bag is refused, not read in part.
      await expect(adapter.getSubjectAttributes('u1')).rejects.toThrow('IAM_ATTRIBUTES_CORRUPT')
      expect(({} as Record<string, unknown>).tier, 'Object.prototype was polluted by the read').toBeUndefined()
    })

    it('a role member with no separator is a global grant, not a scoped one', async () => {
      reset()
      await adapter.saveRole({ id: 'editor', name: 'E', permissions: [] })
      // The shape written by a hand-rolled script, or by a much older version.
      await client.sadd(`${prefix}assignments:u1`, 'editor')
      expect(await adapter.getSubjectRoles('u1')).toEqual(['editor'])
      expect(await adapter.getSubjectScopedRoles('u1')).toEqual([])
    })

    it('a member whose scope half is empty decodes as global on both reads', async () => {
      reset()
      // `role\0` - the encoding's own spelling of "no scope".
      await client.sadd(`${prefix}assignments:u1`, `editor${NUL}`)
      expect(await adapter.getSubjectRoles('u1')).toEqual(['editor'])
      expect(await adapter.getSubjectScopedRoles('u1')).toEqual([])
    })
  })

  describe('two connections at once', () => {
    it('concurrent identical grants converge on one member', async () => {
      reset()
      const other = realClient(PORT as number)
      const b = new IamRedisAdapter<string, string, string, string>({ client: other, keyPrefix: prefix })
      await adapter.saveRole({ id: 'editor', name: 'Editor', permissions: [] })
      await Promise.all(Array.from({ length: 20 }, (_, i) => (i % 2 === 0 ? adapter : b).assignRole('u1', 'editor')))
      expect(await client.smembers(`${prefix}assignments:u1`)).toEqual([`editor${NUL}`])
      expect(await adapter.getSubjectRoles('u1')).toEqual(['editor'])
    }, 30_000)

    it('a revoke on one connection is visible to the other immediately', async () => {
      reset()
      const other = realClient(PORT as number)
      const b = new IamRedisAdapter<string, string, string, string>({ client: other, keyPrefix: prefix })
      await adapter.saveRole({ id: 'editor', name: 'Editor', permissions: [] })
      await adapter.assignRole('u1', 'editor')
      expect(await b.getSubjectRoles('u1')).toEqual(['editor'])
      await b.revokeRole('u1', 'editor')
      // The adapter holds no cache, so this read is the server's answer.
      expect(await adapter.getSubjectRoles('u1')).toEqual([])
    }, 30_000)

    it('a revoke racing a grant from another connection leaves a consistent set', async () => {
      reset()
      const other = realClient(PORT as number)
      const b = new IamRedisAdapter<string, string, string, string>({ client: other, keyPrefix: prefix })
      await adapter.saveRole({ id: 'editor', name: 'Editor', permissions: [] })
      for (let i = 0; i < 10; i++) {
        await adapter.assignRole('u1', 'editor')
        await Promise.all([b.revokeRole('u1', 'editor'), adapter.assignRole('u1', 'editor')])
        const members = await client.smembers(`${prefix}assignments:u1`)
        expect(await adapter.getSubjectRoles('u1')).toEqual(members.length === 0 ? [] : ['editor'])
        await adapter.revokeRole('u1', 'editor')
      }
    }, 30_000)

    // SECURITY: the grant used to outlive a role deleted between the lookup and the add, and came back with the id.
    it('a role deleted from another connection between the lookup and the add leaves no grant', async () => {
      reset()
      const other = realClient(PORT as number)
      const b = new IamRedisAdapter<string, string, string, string>({ client: other, keyPrefix: prefix })
      const racing = realClient(PORT as number)
      const lookup = racing.hget
      let fired = false
      racing.hget = async (key: string, field: string) => {
        const answer = await lookup(key, field)
        if (!fired && field === 'editor') {
          fired = true
          await b.deleteRole('editor')
        }
        return answer
      }
      const a = new IamRedisAdapter<string, string, string, string>({ client: racing, keyPrefix: prefix })
      await a.saveRole({ id: 'editor', name: 'Editor', permissions: [] })
      await expect(a.assignRole('mallory', 'editor')).rejects.toThrow('IAM_ROLE_NOT_FOUND')
      expect(await client.smembers(`${prefix}assignments:mallory`)).toEqual([])
      await a.saveRole({ id: 'editor', name: 'Editor', permissions: [] })
      expect(await b.getSubjectRoles('mallory')).toEqual([])
    }, 30_000)

    it('the migration rewrites a legacy grant in the current encoding', async () => {
      reset()
      const key = `${prefix}assignments:u1`
      await client.sadd(key, 'editor org-1')
      const migrating = new IamRedisAdapter<string, string, string, string>({
        client,
        keyPrefix: prefix,
        migrateLegacyAssignments: true,
      })
      expect(await migrating.getSubjectScopedRoles('u1')).toEqual([{ role: 'editor', scope: 'org-1' }])
      expect(await client.smembers(key)).toEqual([`editor${NUL}org-1`])
    }, 30_000)

    it('a revoke that lands before the migration script is not undone by it', async () => {
      reset()
      const key = `${prefix}assignments:u1`
      const other = new IamRedisAdapter<string, string, string, string>({
        client: realClient(PORT as number),
        keyPrefix: prefix,
      })
      await client.sadd(key, 'editor org-1')
      const migrating = new IamRedisAdapter<string, string, string, string>({
        client: {
          ...client,
          // The adapter has read the legacy member by now, and its script has not run yet.
          eval: async (script: string, numkeys: number, ...rest: string[]) => {
            await other.revokeRole('u1', 'editor', 'org-1')
            return client.raw.eval(script, numkeys, ...rest)
          },
        },
        keyPrefix: prefix,
        migrateLegacyAssignments: true,
      })
      await migrating.getSubjectScopedRoles('u1')
      expect(await client.smembers(key)).toEqual([])
    }, 30_000)

    it('concurrent setSubjectAttributes from two connections keeps a readable bag', async () => {
      reset()
      const other = realClient(PORT as number)
      const b = new IamRedisAdapter<string, string, string, string>({ client: other, keyPrefix: prefix })
      await Promise.all([
        adapter.setSubjectAttributes('u1', { team: 'A' }),
        b.setSubjectAttributes('u1', { plan: 'p' }),
      ])
      const attrs = await adapter.getSubjectAttributes('u1')
      // Last-writer-wins is acceptable; an unparseable blob is not.
      expect(Object.keys(attrs).length).toBeGreaterThan(0)
    }, 30_000)
  })

  describe('agreement with the in-memory reference for the same calls', () => {
    it('the two adapters answer the same role sets for the same script', async () => {
      reset()
      const mem = new IamMemoryAdapter<string, string, string, string>()
      const script = async (a: IamRedisAdapter<string, string, string, string> | IamMemoryAdapter) => {
        await a.saveRole({ id: 'editor', name: 'E', permissions: [] })
        await a.saveRole({ id: 'viewer', name: 'V', permissions: [] })
        await a.assignRole('u1', 'editor')
        await a.assignRole('u1', 'viewer', 'org-1')
        await a.assignRole('u1', 'viewer', 'org-2')
        await a.revokeRole('u1', 'viewer', 'org-1')
        return {
          global: (await a.getSubjectRoles('u1')).sort(),
          scoped: (await (a.getSubjectScopedRoles?.('u1') ?? Promise.resolve([]))).map((s) => `${s.role}@${s.scope}`),
        }
      }
      expect(await script(adapter)).toEqual(await script(mem))
    })
  })
})

// ---------------------------------------------------------------------------
// deleteRole through ioredis itself.
// SECURITY: behind ioredis's own keyPrefix the sweep listed no set, and on a Cluster one master's. Every grant it missed
// came back with the role id.
// ---------------------------------------------------------------------------

const SWEPT: AccessControl.IRole = { id: 'admin', name: 'Admin', permissions: [{ action: 'delete', resource: 'post' }] }
/** Twelve holders spread their sets over every master. The first holds the role in a scope. */
const HOLDERS = Array.from({ length: 12 }, (_, i) => `user-${i}`)

/** An engine over `client`, in a namespace of its own, that grants `SWEPT` to every holder and then deletes it. */
function sweepRun(client: IamRedis.ILike) {
  const namespace = `sweep-${randomBytes(4).toString('hex')}:`
  const reported: string[] = []
  const adapter = new IamRedisAdapter<string, string, string, string>({
    client,
    keyPrefix: namespace,
    onPolicyError: (err, ctx) => reported.push(`${ctx.rowId}: ${err.message}`),
  })
  const engine = new IamEngine<string, string, string, string>({ adapter, cacheTTL: 0 })
  return {
    namespace,
    async grant(): Promise<void> {
      await engine.admin.saveRole(SWEPT)
      for (const [i, u] of HOLDERS.entries()) await engine.admin.assignRole(u, 'admin', i === 0 ? 'org-1' : undefined)
    },
    /** Deletes the role and saves one under its id again: who may delete a post, who holds a grant, what was reported. */
    async deleteAndRecreate(): Promise<{ allowed: string[]; held: string[]; reported: string[] }> {
      await engine.admin.deleteRole('admin')
      await engine.admin.saveRole({ ...SWEPT, name: 'Admin (another team)' })
      const post = { attributes: {}, id: 'p1', type: 'post' }
      const allowed: string[] = []
      const held: string[] = []
      for (const u of HOLDERS) {
        if (await engine.can(u, 'delete', post)) allowed.push(u)
        const scoped = await adapter.getSubjectScopedRoles(u)
        if ((await adapter.getSubjectRoles(u)).includes('admin') || scoped.some((g) => g.role === 'admin')) held.push(u)
      }
      return { allowed, held, reported }
    },
  }
}

suite('deleteRole through ioredis itself, with and without its own keyPrefix', () => {
  it.each([
    ['without a keyPrefix', {}],
    ['with keyPrefix "app:"', { keyPrefix: 'app:' }],
  ])('%s: no former holder keeps the role, and nothing is reported', async (_label, options) => {
    const run = sweepRun(ioredisClient(PORT as number, options))
    await run.grant()
    expect(await run.deleteAndRecreate()).toEqual({ allowed: [], held: [], reported: [] })
  })
})

const clusterSuite = CLUSTER_NAT !== undefined ? describe : describe.skip

clusterSuite('deleteRole on a Redis Cluster through ioredis', () => {
  it.each([
    ['without a keyPrefix', {}, ''],
    ['with keyPrefix as a cluster option', { keyPrefix: 'app:' }, 'app:'],
    ['with keyPrefix in redisOptions', { redisOptions: { keyPrefix: 'app:' } }, 'app:'],
  ] as const)('%s: every master is swept, and nothing is reported', async (_label, options, clientPrefix) => {
    const cluster = clusterClient(options)
    const run = sweepRun(cluster)
    await run.grant()
    // Control: the sets sit on more than one master, so a sweep of one is not enough.
    const pattern = `${clientPrefix}${run.namespace}assignments:*`
    const perMaster = await Promise.all(cluster.nodes('master').map((node) => node.keys(pattern)))
    expect(perMaster.filter((keys) => keys.length > 0).length).toBeGreaterThan(1)
    expect(perMaster.flat()).toHaveLength(HOLDERS.length)

    expect(await run.deleteAndRecreate()).toEqual({ allowed: [], held: [], reported: [] })
  })
})

// SECURITY: with `scaleReads` other than 'master', ioredis sends a read-only command to a replica. Read from a replica
// that was behind, the deleteRole sweep missed the newest grants, assignRole accepted a role deleted a moment ago,
// revokeRole without a scope left the newest grant, and the inherits rewrite and the attribute merge wrote an older
// version back.
clusterSuite("a Redis Cluster read through its replicas (scaleReads 'slave') while they are behind", () => {
  it('deleteRole, assignRole, revokeRole and setSubjectAttributes read what they depend on from the masters', async () => {
    const namespace = `lag-${randomBytes(4).toString('hex')}:`
    const reported: string[] = []
    const reading = clusterClient({ keyPrefix: 'app:', scaleReads: 'slave' })
    const adapter = new IamRedisAdapter<string, string, string, string>({
      client: reading,
      keyPrefix: namespace,
      onPolicyError: (err, ctx) => reported.push(`${ctx.rowId}: ${err.message}`),
    })
    /** The same store, read from the masters. */
    const masters = new IamRedisAdapter<string, string, string, string>({
      client: clusterClient({ keyPrefix: 'app:' }),
      keyPrefix: namespace,
    })
    const refund = { action: 'refund', resource: 'invoice' }
    await adapter.saveRole(SWEPT)
    await adapter.saveRole({ id: 'editor', inherits: ['admin'], name: 'Editor v1', permissions: [refund] })
    await adapter.saveRole({ id: 'viewer', name: 'Viewer', permissions: [] })
    // Control: the client knows a replica of each master, so its reads go to replicas.
    expect(reading.nodes('slave')).toHaveLength(3)
    await waitFor('the replicas to hold the roles', async () => (await adapter.listRoles()).length === 3)

    const letCatchUp = await holdReplicasBehind()
    let mallory = 'not asked'
    try {
      for (const u of HOLDERS) await adapter.assignRole(u, 'admin')
      // Control: a read through this client comes from a replica that has not seen the grants.
      expect(await adapter.getSubjectRoles(HOLDERS[1] as string)).toEqual([])
      // v2 takes the refund permission away.
      await adapter.saveRole({ id: 'editor', inherits: ['admin'], name: 'Editor v2', permissions: [] })
      await adapter.deleteRole('admin')
      mallory = await adapter.assignRole('mallory', 'admin').then(
        () => 'granted',
        (err: Error) => err.message,
      )
      await adapter.assignRole('carol', 'viewer', 'org-1')
      await adapter.revokeRole('carol', 'viewer')
      await adapter.setSubjectAttributes('dave', { suspended: true })
      await adapter.setSubjectAttributes('dave', { plan: 'pro' })
    } finally {
      await letCatchUp()
    }

    const holding: string[] = []
    for (const u of [...HOLDERS, 'mallory']) if ((await masters.getSubjectRoles(u)).length > 0) holding.push(u)
    const editor = await masters.getRole('editor')
    expect({
      carol: await masters.getSubjectScopedRoles('carol'),
      dave: await masters.getSubjectAttributes('dave'),
      editor: { name: editor?.name, permissions: editor?.permissions },
      holding,
      mallory,
      reported,
    }).toEqual({
      carol: [],
      dave: { plan: 'pro', suspended: true },
      editor: { name: 'Editor v2', permissions: [] },
      holding: [],
      mallory: expect.stringContaining('IAM_ROLE_NOT_FOUND'),
      reported: [],
    })
  }, 90_000)
})
