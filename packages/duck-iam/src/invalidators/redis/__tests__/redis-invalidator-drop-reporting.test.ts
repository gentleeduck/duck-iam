import { createHmac } from 'node:crypto'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { hasIamErrorCode } from '../../../core/errors'
import { createIamRedisInvalidator, type IamRedisInvalidator } from '../index'

// `onMessageDropped` reports both sides of a half-rolled-out `secret`, and inbound drops cannot coalesce away a
// publish-failure warning.

type Handler = (message: string) => void

/** A bus that lets a test deliver a message as if a peer had published it. */
function makeBus(): IamRedisInvalidator.IPubSubLike & { deliver: Handler; publishes: string[] } {
  let handler: Handler | null = null
  const publishes: string[] = []
  return {
    deliver(message) {
      if (!handler) throw new Error('nothing subscribed')
      handler(message)
    },
    publish(_channel: string, payload: string) {
      publishes.push(payload)
    },
    publishes,
    subscribe(_channel: string, cb: Handler) {
      handler = cb
    },
    unsubscribe() {},
  }
}

/** A bus whose `publish` always fails, and which can still deliver inbound. */
function makeFailingBus(): IamRedisInvalidator.IPubSubLike & { deliver: Handler } {
  let handler: Handler | null = null
  return {
    deliver(message) {
      if (!handler) throw new Error('nothing subscribed')
      handler(message)
    },
    publish() {
      throw new Error('connection lost')
    },
    subscribe(_channel: string, cb: Handler) {
      handler = cb
    },
    unsubscribe() {},
  }
}

/** Module-level latch state is keyed by channel, so every test needs its own. */
function uniqueChannel(): string {
  return `t-drop-${Math.random().toString(36).slice(2)}`
}

describe('an inbound drop is reported to the operator, not only to the log', () => {
  let warnSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
  })
  afterEach(() => {
    warnSpy.mockRestore()
  })

  it('a signed peer talking to an unsigned node reports the mismatch', () => {
    // The node has no secret and the peer signs, so every peer invalidation is refused.
    const channel = uniqueChannel()
    const bus = makeBus()
    const seen: { reason: string; channel: string }[] = []
    const inv = createIamRedisInvalidator({
      channel,
      client: bus,
      onMessageDropped: (reason, ch) => seen.push({ channel: ch, reason }),
    })
    inv.subscribe(() => {})

    bus.deliver(
      JSON.stringify({
        payload: { event: { kind: 'all' }, instanceId: 'peer', ts: Date.now() },
        sig: 'ab'.repeat(32),
        v: 1,
      }),
    )

    expect(seen).toEqual([{ channel, reason: 'v:1 envelope received without secret configured' }])
  })

  it('an unsigned peer talking to a signed node reports the mismatch', () => {
    // The other half of the same rollout, and a different code path.
    const channel = uniqueChannel()
    const bus = makeBus()
    const seen: string[] = []
    const inv = createIamRedisInvalidator({
      channel,
      client: bus,
      onMessageDropped: (reason) => seen.push(reason),
      secret: 'shared-secret',
    })
    inv.subscribe(() => {})

    bus.deliver(JSON.stringify({ event: { kind: 'all' }, instanceId: 'peer' }))

    expect(seen).toEqual(['unsigned message with secret configured'])
  })

  it('the handler is never called for a dropped message', () => {
    // Reporting must not turn into applying: a mismatch is still refused.
    const channel = uniqueChannel()
    const bus = makeBus()
    const applied: unknown[] = []
    const inv = createIamRedisInvalidator({ channel, client: bus, onMessageDropped: () => {}, secret: 's' })
    inv.subscribe((e) => applied.push(e))

    bus.deliver(JSON.stringify({ event: { kind: 'all' }, instanceId: 'peer' }))

    expect(applied).toEqual([])
  })

  it('the hook replaces the console warning rather than doubling it', () => {
    const channel = uniqueChannel()
    const bus = makeBus()
    const inv = createIamRedisInvalidator({ channel, client: bus, onMessageDropped: () => {}, secret: 's' })
    inv.subscribe(() => {})

    bus.deliver(JSON.stringify({ event: { kind: 'all' }, instanceId: 'peer' }))

    expect(warnSpy.mock.calls.filter((c: unknown[]) => /dropping unverifiable/.test(String(c[0])))).toEqual([])
  })

  it('a throwing hook does not escape into the message handler', () => {
    // Fail-soft like the other hooks; a throwing pub/sub callback takes the client's listener down with it.
    const channel = uniqueChannel()
    const bus = makeBus()
    const inv = createIamRedisInvalidator({
      channel,
      client: bus,
      onMessageDropped: () => {
        throw new Error('operator hook blew up')
      },
      secret: 's',
    })
    inv.subscribe(() => {})

    expect(() => bus.deliver(JSON.stringify({ event: { kind: 'all' }, instanceId: 'peer' }))).not.toThrow()
  })

  it('a matching secret still applies the peer event - the control', () => {
    // Guards against an invalidator that drops everything.
    const channel = uniqueChannel()
    const bus = makeBus()
    const applied: unknown[] = []
    const dropped: string[] = []
    const peer = createIamRedisInvalidator({ channel, client: bus, secret: 'shared-secret' })
    const inv = createIamRedisInvalidator({
      channel,
      client: bus,
      onMessageDropped: (r) => dropped.push(r),
      secret: 'shared-secret',
    })
    inv.subscribe((e) => applied.push(e))

    peer.publish({ kind: 'all' })
    const wire = bus.publishes[0]
    expect(wire).toBeDefined()
    bus.deliver(wire as string)

    expect(dropped).toEqual([])
    expect(applied).toEqual([{ kind: 'all' }])
  })
})

// A peer that holds the secret can still send nonsense: an older build, or a hand-written publisher. The signature is
// right in all of these, so each one has to be refused by its own check.
describe('a correctly signed message of the wrong shape is refused, and says why', () => {
  const SECRET = 'shared-secret'

  /** Signs `payload` as the invalidator does. The keys must already be in alphabetical order. */
  function signed(payload: object): string {
    return JSON.stringify({
      payload,
      sig: createHmac('sha256', SECRET).update(JSON.stringify(payload)).digest('hex'),
      v: 2,
    })
  }

  function node(secret: string | null = SECRET) {
    const channel = uniqueChannel()
    const bus = makeBus()
    const applied: unknown[] = []
    const dropped: string[] = []
    const inv = createIamRedisInvalidator({
      channel,
      client: bus,
      onMessageDropped: (reason) => dropped.push(reason),
      secret,
    })
    inv.subscribe((e) => applied.push(e))
    return { applied, channel, deliver: bus.deliver, dropped }
  }

  const event = { kind: 'all' }

  it('applies the same message when nothing is wrong with it - the control', () => {
    const { applied, channel, deliver, dropped } = node()
    deliver(signed({ channel, event, instanceId: 'peer', ts: Date.now() }))
    expect(dropped).toEqual([])
    expect(applied).toEqual([event])
  })

  it.each<[string, (channel: string) => object, string]>([
    ['no channel', () => ({ event, instanceId: 'peer', ts: Date.now() }), 'malformed inner payload (channel)'],
    ['no time', (channel) => ({ channel, event, instanceId: 'peer' }), 'missing or invalid ts'],
    ['a time that is text', (channel) => ({ channel, event, instanceId: 'peer', ts: 'now' }), 'missing or invalid ts'],
    ['no sender', (channel) => ({ channel, event, ts: Date.now() }), 'malformed inner payload (instanceId)'],
    ['no event', (channel) => ({ channel, instanceId: 'peer', ts: Date.now() }), 'malformed inner payload (event)'],
  ])('%s', (_name, payload, reason) => {
    const { applied, channel, deliver, dropped } = node()
    deliver(signed(payload(channel)))
    expect(dropped).toEqual([reason])
    expect(applied).toEqual([])
  })

  it.each<[string, unknown]>([
    ['a signature that is not text', { payload: { event }, sig: 5, v: 2 }],
    ['no signature', { payload: { event }, v: 2 }],
    ['a payload that is text', { payload: 'all', sig: 'ab'.repeat(32), v: 2 }],
    ['no payload', { payload: null, sig: 'ab'.repeat(32), v: 2 }],
  ])('%s', (_name, message) => {
    const { applied, deliver, dropped } = node()
    deliver(JSON.stringify(message))
    expect(dropped).toEqual(['malformed envelope'])
    expect(applied).toEqual([])
  })

  it('without a secret, a message that names no sender is refused too', () => {
    const { applied, deliver, dropped } = node(null)
    deliver(JSON.stringify({ event }))
    expect(dropped).toEqual(['malformed legacy payload (instanceId)'])
    expect(applied).toEqual([])
  })

  it.each(['null', '7', '"all"', 'true'])('%s is JSON but no message: it is dropped, and nothing throws', (message) => {
    const { applied, deliver } = node(null)
    expect(() => deliver(message)).not.toThrow()
    expect(applied).toEqual([])
  })

  it('lists nested too deep are refused before the signature is checked', () => {
    const { applied, deliver, dropped } = node()
    deliver(JSON.stringify({ payload: [[[[[[[[[]]]]]]]]], sig: 'ab'.repeat(32), v: 2 }))
    expect(dropped).toEqual(['payload exceeds depth/key limits'])
    expect(applied).toEqual([])
  })

  it('an empty secret is refused at construction, since it would sign with nothing', () => {
    try {
      createIamRedisInvalidator({ client: makeBus(), secret: '' })
      throw new Error('expected IAM_REDIS_INVALIDATOR_SECRET_EMPTY')
    } catch (err) {
      if (!hasIamErrorCode(err, 'IAM_REDIS_INVALIDATOR_SECRET_EMPTY')) throw err
    }
  })
})

describe('inbound drops and publish failures do not share a coalescing budget', () => {
  let warnSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
  })
  afterEach(() => {
    warnSpy.mockRestore()
  })

  it('a junk inbound message does not suppress the publish-failure warning', () => {
    const channel = uniqueChannel()
    const bus = makeFailingBus()
    const inv = createIamRedisInvalidator({ channel, client: bus, secret: 'shared-secret' })
    inv.subscribe(() => {})

    // The attacker's move: one message, claiming the channel's warn window.
    bus.deliver(JSON.stringify({ event: { kind: 'all' }, instanceId: 'peer' }))
    // The operator's outage, in the same window.
    inv.publish({ kind: 'all' })

    const warns = warnSpy.mock.calls.map((c: unknown[]) => String(c[0]))
    expect(warns.filter((m: string) => /publish failed/.test(m))).toHaveLength(1)
    expect(warns.filter((m: string) => /unsigned message with secret configured/.test(m))).toHaveLength(1)
  })

  it('each kind still coalesces within its own window', () => {
    // The separation must not have cost the rate limiting it namespaces.
    const channel = uniqueChannel()
    const bus = makeFailingBus()
    const inv = createIamRedisInvalidator({ channel, client: bus, secret: 'shared-secret' })
    inv.subscribe(() => {})

    for (let i = 0; i < 5; i++) {
      bus.deliver(JSON.stringify({ event: { kind: 'all' }, instanceId: 'peer' }))
      inv.publish({ kind: 'all' })
    }

    const warns = warnSpy.mock.calls.map((c: unknown[]) => String(c[0]))
    expect(warns.filter((m: string) => /publish failed/.test(m))).toHaveLength(1)
    expect(warns.filter((m: string) => /unsigned message with secret configured/.test(m))).toHaveLength(1)
  })

  it('the next warning, a minute later, says how many were kept quiet', () => {
    vi.useFakeTimers()
    try {
      const channel = uniqueChannel()
      const bus = makeBus()
      const inv = createIamRedisInvalidator({ channel, client: bus, secret: 'shared-secret' })
      inv.subscribe(() => {})
      const refused = JSON.stringify({ event: { kind: 'all' }, instanceId: 'peer' })

      for (let i = 0; i < 5; i++) bus.deliver(refused)
      vi.advanceTimersByTime(60_000)
      bus.deliver(refused)

      const warns = warnSpy.mock.calls.map((c: unknown[]) => String(c[0]))
      const drops = warns.filter((m: string) => /unsigned message with secret configured/.test(m))
      expect(drops).toHaveLength(2)
      expect(drops[1]).toContain('4 prior drops coalesced')
    } finally {
      vi.useRealTimers()
    }
  })
})

// Giving each engine its own invalidator puts two on one channel in one process. A forged message reaches both, and the
// first one to report it must not use up the other's window.
describe('two invalidators on one channel each report their own drops', () => {
  let warnSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
  })
  afterEach(() => {
    warnSpy.mockRestore()
  })

  /** Two invalidators on one channel, each on its own bus as two engines would be, each with its own hook. */
  function twoOnOneChannel(bus: () => IamRedisInvalidator.IPubSubLike & { deliver: Handler } = makeBus) {
    const channel = uniqueChannel()
    const nodes = [bus(), bus()].map((client) => {
      const heard: { reason: string; suppressed: number }[] = []
      const inv = createIamRedisInvalidator({
        channel,
        client,
        onMessageDropped: (reason, _channel, suppressed) => heard.push({ reason, suppressed }),
        secret: 'shared-secret',
      })
      inv.subscribe(() => {})
      return { deliver: client.deliver, heard, inv }
    })
    /** Hands `message` to both, as Redis does for every subscriber on the channel. */
    const deliver = (message: string): void => {
      for (const node of nodes) node.deliver(message)
    }
    return { deliver, nodes }
  }

  const forged = JSON.stringify({ payload: { event: { kind: 'all' } }, sig: 'ab'.repeat(32), v: 2 })

  it('a forged message that reaches both is reported by both hooks', () => {
    const { deliver, nodes } = twoOnOneChannel()
    deliver(forged)
    expect(nodes.map((node) => node.heard)).toEqual([
      [{ reason: 'signature mismatch', suppressed: 0 }],
      [{ reason: 'signature mismatch', suppressed: 0 }],
    ])
  })

  it('a publish failure is reported by each, too', () => {
    const { nodes } = twoOnOneChannel(makeFailingBus)
    for (const node of nodes) node.inv.publish({ kind: 'all' })
    expect(nodes.map((node) => node.heard)).toEqual([
      [{ reason: 'publish failed (connection lost)', suppressed: 0 }],
      [{ reason: 'publish failed (connection lost)', suppressed: 0 }],
    ])
  })

  it('each still coalesces its own drops for 60 s, then says how many it held back', () => {
    vi.useFakeTimers()
    try {
      const { deliver, nodes } = twoOnOneChannel()
      for (let i = 0; i < 5; i++) deliver(forged)
      vi.advanceTimersByTime(59_999)
      deliver(forged)
      expect(nodes.map((node) => node.heard.length)).toEqual([1, 1])

      vi.advanceTimersByTime(1)
      deliver(forged)
      const reported = [
        { reason: 'signature mismatch', suppressed: 0 },
        { reason: 'signature mismatch', suppressed: 5 },
      ]
      expect(nodes.map((node) => node.heard)).toEqual([reported, reported])
    } finally {
      vi.useRealTimers()
    }
  })
})
