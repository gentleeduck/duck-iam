import { EventEmitter } from 'node:events'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine/engine'
import { createIamRedisInvalidator, type IamRedisInvalidator } from '../index'

// One `sub` connection shared by several invalidators, a subscribe tried again, and a subscription that is gone. The
// page's ioredis wrapper sent a connection-wide UNSUBSCRIBE when one engine was disposed, so the others went deaf and
// still said they were subscribed; it kept the listener of every attempt, so after a retried subscribe each envelope
// was handled twice and the copy reported as a replay. On Workers no subscription outlives its request, and the
// invalidator still said it was subscribed.

/**
 * An ioredis connection as the invalidator page's wrapper sees it: one set of channels for the whole connection, so
 * UNSUBSCRIBE drops a channel however many subscribed to it, and every `message` listener hears every channel.
 */
class FakeSubConnection extends EventEmitter {
  readonly channels = new Set<string>()
  status: 'ready' | 'reconnecting' = 'ready'
  refuse = 0
  async subscribe(channel: string): Promise<void> {
    if (this.refuse > 0) {
      this.refuse--
      throw new Error('NOPERM this user has no permissions to access the channel')
    }
    this.channels.add(channel)
  }
  async unsubscribe(channel: string): Promise<void> {
    this.channels.delete(channel)
  }
  /** The connection drops: Redis forgets its channels, and ioredis says `close` and then reconnects. */
  lose(): void {
    this.channels.clear()
    this.status = 'reconnecting'
    this.emit('close')
  }
  /** The connection is back, with no channel, as ioredis made with `autoResubscribe: false` leaves it. */
  reconnect(): void {
    this.status = 'ready'
    this.emit('ready')
  }
  /** What Redis sends a subscriber of `channel`. */
  deliver(channel: string, message: string): void {
    if (this.channels.has(channel)) this.emit('message', channel, message)
  }
}

/** A publishing connection that delivers to every `sub`. */
function makePub(subs: FakeSubConnection[]) {
  return {
    publish(channel: string, message: string): Promise<number> {
      for (const sub of subs) sub.deliver(channel, message)
      return Promise.resolve(1)
    },
  }
}

// The wrapper the invalidator page shows for ioredis, kept as it is written there.
const channelsOf = new WeakMap<FakeSubConnection, Map<string, number>>()

function ioredisPubSub(
  pub: { publish(channel: string, message: string): Promise<number> },
  sub: FakeSubConnection,
  onBack?: () => void,
): IamRedisInvalidator.IPubSubLike {
  const counts = channelsOf.get(sub) ?? new Map<string, number>()
  channelsOf.set(sub, counts)
  type Listener = (chan: string, message: string) => void
  const handlers = new Map<(message: string) => void, { ch: string; listener: Listener }>()
  const live = new Set<string>() // the channels Redis took on this connection since it last connected
  let retry: ReturnType<typeof setTimeout> | undefined

  const resubscribe = async () => {
    retry = undefined
    let refused = false
    for (const ch of new Set([...handlers.values()].map((held) => held.ch))) {
      try {
        await sub.subscribe(ch)
        live.add(ch)
      } catch {
        refused = true // NOAUTH or an ACL refusal: isSubscribed answers false until a retry gets through
      }
    }
    if (refused) retry ??= setTimeout(resubscribe, 5_000).unref()
    else onBack?.()
  }
  const lost = () => live.clear()
  const back = () => void resubscribe()

  /** Undoes what `subscribe` attached for `handler`; answers how many handlers on `sub` still count its channel. */
  const detach = (handler: (message: string) => void): number | undefined => {
    const held = handlers.get(handler)
    if (held === undefined) return undefined
    handlers.delete(handler)
    sub.off('message', held.listener)
    if (handlers.size === 0) {
      sub.off('ready', back).off('close', lost)
      clearTimeout(retry)
      retry = undefined
      live.clear()
    }
    const left = (counts.get(held.ch) ?? 1) - 1
    if (left > 0) counts.set(held.ch, left)
    else counts.delete(held.ch)
    return left
  }

  return {
    publish: (ch, msg) => pub.publish(ch, msg),
    subscribe: async (ch, handler) => {
      const listener: Listener = (chan, message) => {
        if (chan === ch) handler(message)
      }
      if (handlers.size === 0) sub.on('ready', back).on('close', lost)
      // Counted before SUBSCRIBE goes out, so another wrapper's release meanwhile sends no UNSUBSCRIBE under it.
      handlers.set(handler, { ch, listener })
      counts.set(ch, (counts.get(ch) ?? 0) + 1)
      sub.on('message', listener)
      try {
        await sub.subscribe(ch)
      } catch (err) {
        detach(handler) // a refused attempt leaves nothing behind
        throw err
      }
      if (handlers.has(handler)) live.add(ch)
    },
    unsubscribe: async (ch, handler) => {
      // UNSUBSCRIBE only once nothing on the connection listens to `ch` or is subscribing to it.
      if (handler !== undefined && detach(handler) === 0) await sub.unsubscribe(ch)
    },
    isSubscribed: (ch) => sub.status === 'ready' && live.has(ch),
  }
}

const POST = { attributes: {}, type: 'post' }
const VIEWER = { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }

/** Lets the invalidator's promise chains settle. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 5))

/** An engine over its own memory store, which a peer's revoke reaches only through the bus. */
function engineOn(client: IamRedisInvalidator.IPubSubLike, adapter = new IamMemoryAdapter()) {
  return new IamEngine({ adapter, cacheTTL: 300, invalidator: createIamRedisInvalidator({ client, secret: 'k' }) })
}

describe("the invalidator page's ioredis wrapper", () => {
  /** From the wrapper's first statement to `isSubscribed`, the part that holds the logic. */
  const logicOf = (text: string) => {
    const start = text.indexOf('  const counts = channelsOf.get(sub)')
    return text.slice(start, text.indexOf('    isSubscribed: (ch) => sub.status', start))
  }

  it('is the one this file runs, line for line', () => {
    const repo = join(import.meta.dirname, '../../../../../..')
    const page = readFileSync(join(repo, 'docs/duck-iam-docs/content/docs/integrations/invalidators/redis.mdx'), 'utf8')
    const copy = readFileSync(join(import.meta.dirname, 'redis-invalidator-shared-connection.test.ts'), 'utf8')
    expect(logicOf(page).length).toBeGreaterThan(500)
    expect(logicOf(copy)).toBe(logicOf(page))
    expect(page).toContain('new Redis({ autoResubscribe: false })')
  })
})

describe('invalidators that share one subscriber connection', () => {
  let warn: ReturnType<typeof vi.spyOn>
  beforeEach(() => {
    warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
  })
  afterEach(() => {
    warn.mockRestore()
    vi.unstubAllGlobals()
    vi.useRealTimers()
  })

  it('tells the client which handler leaves, so it can remove only that one', async () => {
    const calls: Array<[string, unknown]> = []
    const given: Array<(message: string) => void> = []
    const inv = createIamRedisInvalidator({
      client: {
        publish: () => undefined,
        subscribe: (_ch, handler) => void given.push(handler),
        unsubscribe: (ch, handler) => void calls.push([ch, handler]),
      },
      secret: 'k',
    })
    const off = inv.subscribe(() => {})
    await settle()
    off()
    expect(calls).toEqual([['duck-iam:invalidate', given[0]]])
  })

  it('a disposed engine leaves the others on the connection hearing, and leaks no listener', async () => {
    const subA = new FakeSubConnection()
    const subB = new FakeSubConnection()
    const pub = makePub([subA, subB])
    const storeA = new IamMemoryAdapter({ roles: [VIEWER] })
    const storeB = new IamMemoryAdapter({ roles: [VIEWER] })
    const writer = engineOn(ioredisPubSub(pub, subA), storeA)
    const lasting = engineOn(ioredisPubSub(pub, subB), storeB)
    for (let i = 0; i < 5; i++) {
      const passing = engineOn(ioredisPubSub(pub, subB), storeB)
      await settle()
      passing.dispose()
    }
    await settle()
    await storeA.assignRole('alice', 'viewer')
    await storeB.assignRole('alice', 'viewer')
    expect(await lasting.can('alice', 'read', POST)).toBe(true)

    await storeB.revokeRole('alice', 'viewer')
    await writer.admin.revokeRole('alice', 'viewer')
    await settle()

    expect(await lasting.can('alice', 'read', POST)).toBe(false)
    expect((await lasting.healthCheck()).invalidator).toBeUndefined()
    expect(subB.listenerCount('message')).toBe(1)
    expect(subB.listenerCount('ready')).toBe(1)
    expect(subB.listenerCount('close')).toBe(1)
    expect(subB.channels.has('duck-iam:invalidate')).toBe(true)
  })

  it('handles each envelope once after a refused subscribe was tried again', async () => {
    vi.useFakeTimers({ now: 1_000_000, toFake: ['Date'] })
    const sub = new FakeSubConnection()
    sub.refuse = 1
    const heard: unknown[] = []
    const dropped: string[] = []
    const kept: Array<(message: string) => void> = []
    // A wrapper that keeps the listener of every attempt, as the page's did: the invalidator must quiet the old one.
    const client: IamRedisInvalidator.IPubSubLike = {
      publish: makePub([sub]).publish,
      subscribe: async (ch, handler) => {
        kept.push(handler)
        sub.on('message', (chan: string, message: string) => {
          if (chan === ch) handler(message)
        })
        await sub.subscribe(ch)
      },
    }
    const refused: Error[] = []
    const inv = createIamRedisInvalidator({
      client,
      onMessageDropped: (reason) => void dropped.push(reason),
      onSubscribeError: (err) => void refused.push(err),
      secret: 'k',
    })
    inv.subscribe((event) => void heard.push(event))
    await vi.waitFor(() => expect(refused).toHaveLength(1))
    vi.setSystemTime(1_000_000 + 6_000)
    inv.publish({ kind: 'all' })
    await vi.waitFor(() => expect(inv.status?.().subscribed).toBe(true))
    expect(kept).toHaveLength(2)

    const peer = createIamRedisInvalidator({ client: makePub([sub]) as never, secret: 'k' })
    peer.publish({ kind: 'roles', roleId: 'viewer' })
    await settle()

    expect(heard).toEqual([{ kind: 'all' }, { kind: 'roles', roleId: 'viewer' }])
    expect(dropped).toEqual([])
  })

  it('handles each envelope once after the engine let go of it and took it again', async () => {
    const sub = new FakeSubConnection()
    const heard: unknown[] = []
    const client: IamRedisInvalidator.IPubSubLike = {
      publish: () => undefined,
      // Keeps every listener and never unsubscribes, the worst a wrapper can do.
      subscribe: async (ch, handler) => {
        sub.on('message', (chan: string, message: string) => {
          if (chan === ch) handler(message)
        })
        await sub.subscribe(ch)
      },
    }
    // Unsigned, so no replay check hides a second copy.
    const inv = createIamRedisInvalidator({ client })
    const off = inv.subscribe(() => {})
    await settle()
    off()
    inv.subscribe((event) => void heard.push(event))
    await settle()

    createIamRedisInvalidator({ client: makePub([sub]) as never }).publish({ kind: 'all' })
    await settle()

    expect(heard).toEqual([{ kind: 'all' }])
  })
})

describe('an invalidator whose subscription is gone', () => {
  let warn: ReturnType<typeof vi.spyOn>
  beforeEach(() => {
    warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
  })
  afterEach(() => {
    warn.mockRestore()
    vi.unstubAllGlobals()
  })

  it('reports itself unsubscribed while the client says the connection is down, and subscribed once it is back', async () => {
    const sub = new FakeSubConnection()
    const engine = engineOn(ioredisPubSub(makePub([sub]), sub))
    await settle()
    expect((await engine.healthCheck()).invalidator).toBeUndefined()

    sub.status = 'reconnecting'
    const health = await engine.healthCheck()
    expect(health.invalidator).toEqual({ subscribed: false })
    expect(health.ok).toBe(true)

    sub.status = 'ready'
    expect((await engine.healthCheck()).invalidator).toBeUndefined()
  })

  it('reports itself unsubscribed when the client throws on the question, as it cannot say', async () => {
    const inv = createIamRedisInvalidator({
      client: {
        isSubscribed: () => {
          throw new Error('client closed')
        },
        publish: () => undefined,
        subscribe: () => undefined,
      },
      secret: 'k',
    })
    inv.subscribe(() => {})
    await settle()
    expect(inv.status?.()).toEqual({ subscribed: false })
  })

  it.each([
    ['navigator.userAgent', () => vi.stubGlobal('navigator', { userAgent: 'Cloudflare-Workers' })],
    [
      'WebSocketPair, at a compat date with no user agent',
      () => vi.stubGlobal('WebSocketPair', function WebSocketPair() {}),
    ],
  ])('on Cloudflare Workers, found by %s, does not subscribe, says so, and still publishes', async (how, onWorkers) => {
    onWorkers()
    const subscribed: string[] = []
    const published: string[] = []
    const inv = createIamRedisInvalidator({
      channel: `workers-${how.length}`,
      client: {
        publish: (_ch, msg) => void published.push(msg),
        subscribe: (ch) => void subscribed.push(ch),
      },
      secret: 'k',
    })
    const heard: unknown[] = []
    inv.subscribe((event) => void heard.push(event))
    await settle()

    expect(subscribed).toEqual([])
    expect(inv.status?.()).toEqual({ subscribed: false })
    inv.publish({ kind: 'all' })
    expect(published).toHaveLength(1)
    // Engines that share the invalidator in one isolate still hear each other.
    expect(heard).toEqual([{ kind: 'all' }])
    expect(warn.mock.calls.flat().join('\n')).toContain('Cloudflare Workers')
  })
})

// ioredis subscribes again after a reconnect on its own, and drops a refusal without a word: an ACL changed meanwhile
// left the node deaf until restart while the page's wrapper still said it was subscribed. The page's wrapper now turns
// that off and subscribes again itself.
describe("the page's ioredis wrapper after a reconnect", () => {
  let warn: ReturnType<typeof vi.spyOn>
  beforeEach(() => {
    warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  })
  afterEach(() => {
    warn.mockRestore()
    vi.useRealTimers()
  })

  it('reports a refused SUBSCRIBE as unsubscribed, and hears again once a retry gets through', async () => {
    const sub = new FakeSubConnection()
    const peerSub = new FakeSubConnection()
    const pub = makePub([sub, peerSub])
    const store = new IamMemoryAdapter({ assignments: { u1: ['viewer'] }, roles: [VIEWER] })
    const engine = engineOn(ioredisPubSub(pub, sub), store)
    await vi.advanceTimersByTimeAsync(10)
    expect((await engine.healthCheck()).invalidator).toBeUndefined()

    sub.lose()
    sub.refuse = 1
    sub.reconnect()
    await vi.advanceTimersByTimeAsync(10)
    expect((await engine.healthCheck()).invalidator).toEqual({ subscribed: false })
    expect(sub.channels.has('duck-iam:invalidate')).toBe(false)

    await vi.advanceTimersByTimeAsync(5_000)
    expect((await engine.healthCheck()).invalidator).toBeUndefined()
    expect(await engine.can('u1', 'read', POST)).toBe(true)
    await store.revokeRole('u1', 'viewer')
    engineOn(ioredisPubSub(pub, peerSub), store).cache.invalidateSubject('u1')
    await vi.advanceTimersByTimeAsync(10)
    expect(await engine.can('u1', 'read', POST)).toBe(false)
  })

  it('runs onBack once the SUBSCRIBE after a reconnect is answered, so what was missed meanwhile is dropped', async () => {
    const sub = new FakeSubConnection()
    const peerSub = new FakeSubConnection()
    const pub = makePub([sub, peerSub])
    const store = new IamMemoryAdapter({ assignments: { u1: ['viewer'] }, roles: [VIEWER] })
    const engine: IamEngine = engineOn(
      ioredisPubSub(pub, sub, () => engine.cache.invalidate({ broadcast: false })),
      store,
    )
    await vi.advanceTimersByTimeAsync(10)
    expect(await engine.can('u1', 'read', POST)).toBe(true)

    sub.lose()
    await store.revokeRole('u1', 'viewer')
    engineOn(ioredisPubSub(pub, peerSub), store).cache.invalidateSubject('u1')
    await vi.advanceTimersByTimeAsync(10)
    sub.reconnect()
    await vi.advanceTimersByTimeAsync(10)

    expect(sub.channels.has('duck-iam:invalidate')).toBe(true)
    expect(await engine.can('u1', 'read', POST)).toBe(false)
  })

  it('CONTROL: without onBack the revoke published while the connection was down is missed', async () => {
    const sub = new FakeSubConnection()
    const peerSub = new FakeSubConnection()
    const pub = makePub([sub, peerSub])
    const store = new IamMemoryAdapter({ assignments: { u1: ['viewer'] }, roles: [VIEWER] })
    const engine = engineOn(ioredisPubSub(pub, sub), store)
    await vi.advanceTimersByTimeAsync(10)
    expect(await engine.can('u1', 'read', POST)).toBe(true)

    sub.lose()
    await store.revokeRole('u1', 'viewer')
    engineOn(ioredisPubSub(pub, peerSub), store).cache.invalidateSubject('u1')
    await vi.advanceTimersByTimeAsync(10)
    sub.reconnect()
    await vi.advanceTimersByTimeAsync(10)

    expect(await engine.can('u1', 'read', POST)).toBe(true)
  })
})

/**
 * A connection on a slow link: Redis applies each command in the order it was sent, but the answer comes only when the
 * test lets it. The invalidator page's wrapper counts a subscription from when its SUBSCRIBE is sent.
 */
class SlowSubConnection extends FakeSubConnection {
  private readonly answers: Array<() => void> = []
  override subscribe(channel: string): Promise<void> {
    this.channels.add(channel)
    return new Promise((resolve) => this.answers.push(resolve))
  }
  override unsubscribe(channel: string): Promise<void> {
    this.channels.delete(channel)
    return new Promise((resolve) => this.answers.push(resolve))
  }
  /** Sends the answers owed one at a time, in the order the commands went out, until none is left. */
  async answerAll(): Promise<void> {
    for (let round = 0; round < 20; round++) {
      await settle()
      const answer = this.answers.shift()
      if (answer === undefined) return
      answer()
    }
  }
}

// An engine let go of while its subscribe is still on the wire. The invalidator released what the subscribe added once
// its answer came, but the next engine's SUBSCRIBE had gone out before that UNSUBSCRIBE, so Redis applied them in that
// order and the connection was left hearing nothing, while the invalidator said it was subscribed.
describe('an engine let go of while its subscribe is still on the wire', () => {
  let warn: ReturnType<typeof vi.spyOn>
  beforeEach(() => {
    warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
  })
  afterEach(() => {
    warn.mockRestore()
  })

  it('one invalidator the engines share: the next engine still hears a revoke', async () => {
    const sub = new SlowSubConnection()
    const peerSub = new FakeSubConnection()
    const pub = makePub([sub, peerSub])
    const shared = createIamRedisInvalidator({ client: ioredisPubSub(pub, sub), secret: 'k' })
    const store = new IamMemoryAdapter({ assignments: { u1: ['viewer'] }, roles: [VIEWER] })
    const leaving = new IamEngine({ adapter: store, cacheTTL: 300, invalidator: shared })
    leaving.dispose()
    const next = new IamEngine({ adapter: store, cacheTTL: 300, invalidator: shared })
    await sub.answerAll()

    expect(sub.channels.has('duck-iam:invalidate')).toBe(true)
    expect(shared.status?.()).toEqual({ subscribed: true })
    expect(await next.can('u1', 'read', POST)).toBe(true)
    await store.revokeRole('u1', 'viewer')
    const writer = engineOn(ioredisPubSub(pub, peerSub), store)
    await settle()
    writer.cache.invalidateSubject('u1')
    await settle()
    expect(await next.can('u1', 'read', POST)).toBe(false)
  })

  it('an invalidator per engine on one connection, with the wrapper counting before the answer', async () => {
    const sub = new SlowSubConnection()
    const pub = makePub([sub])
    const store = new IamMemoryAdapter({ assignments: { u1: ['viewer'] }, roles: [VIEWER] })
    const old = engineOn(ioredisPubSub(pub, sub), store)
    await sub.answerAll()
    const next = engineOn(ioredisPubSub(pub, sub), store)
    old.dispose()
    await sub.answerAll()

    expect(sub.channels.has('duck-iam:invalidate')).toBe(true)
    expect(await next.can('u1', 'read', POST)).toBe(true)
    await store.revokeRole('u1', 'viewer')
    const writer = engineOn(ioredisPubSub(pub, new FakeSubConnection()), store)
    writer.cache.invalidateSubject('u1')
    await settle()
    expect(await next.can('u1', 'read', POST)).toBe(false)
  })

  it('CONTROL: an engine let go of once its subscribe is answered leaves the next one hearing', async () => {
    const sub = new SlowSubConnection()
    const pub = makePub([sub])
    const shared = createIamRedisInvalidator({ client: ioredisPubSub(pub, sub), secret: 'k' })
    const store = new IamMemoryAdapter({ roles: [VIEWER] })
    const leaving = new IamEngine({ adapter: store, cacheTTL: 300, invalidator: shared })
    await sub.answerAll()
    leaving.dispose()
    new IamEngine({ adapter: store, cacheTTL: 300, invalidator: shared })
    await sub.answerAll()
    expect(sub.channels.has('duck-iam:invalidate')).toBe(true)
    expect(shared.status?.()).toEqual({ subscribed: true })
  })
})

describe('a subscribe that waits for an earlier release', () => {
  it('is not sent when its engine is let go of before then, and nothing is released for it', async () => {
    const sent: string[] = []
    const answers: Array<() => void> = []
    const late = () => new Promise<void>((resolve) => answers.push(resolve))
    const shared = createIamRedisInvalidator({
      client: {
        publish: () => undefined,
        subscribe: () => {
          sent.push('SUBSCRIBE')
          return late()
        },
        unsubscribe: () => {
          sent.push('UNSUBSCRIBE')
          return late()
        },
      },
      secret: 'k',
    })
    const offFirst = shared.subscribe(() => {})
    offFirst()
    const offSecond = shared.subscribe(() => {})
    offSecond()
    for (let i = 0; i < 10; i++) {
      await settle()
      answers.shift()?.()
    }
    // The first engine's subscribe, released at once and again once answered; the second never sent.
    expect(sent).toEqual(['SUBSCRIBE', 'UNSUBSCRIBE', 'UNSUBSCRIBE'])
  })
})
