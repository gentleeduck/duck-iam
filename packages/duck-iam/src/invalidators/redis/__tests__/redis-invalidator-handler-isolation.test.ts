import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine/engine'
import type { IamEngineTypes } from '../../../core/engine/engine.types'
import { createIamRedisInvalidator, type IamRedisInvalidator } from '../index'

function makeBus(): { client: IamRedisInvalidator.IPubSubLike; publish: (msg: string) => void; published: string[] } {
  let handler: ((m: string) => void) | null = null
  const published: string[] = []
  return {
    client: {
      publish(_channel, message) {
        published.push(message)
      },
      subscribe(_channel, h) {
        handler = h
      },
      unsubscribe() {},
    },
    publish(msg) {
      handler?.(msg)
    },
    published,
  }
}

// Engines can share one invalidator; a throwing handler must not stop the others clearing their caches.
describe('redis invalidator isolates a throwing handler', () => {
  let errSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    errSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
  })

  afterEach(() => {
    errSpy.mockRestore()
  })

  function wired() {
    const a = makeBus()
    const b = makeBus()
    const ch = `t-iso-${Math.random().toString(36).slice(2)}`
    const invA = createIamRedisInvalidator({ channel: ch, client: a.client, secret: 'k' })
    const invB = createIamRedisInvalidator({ channel: ch, client: b.client, secret: 'k' })
    return { a, b, invA, invB }
  }

  it('still delivers to a later handler when an earlier one throws', () => {
    const { a, b, invA, invB } = wired()
    const received: IamEngineTypes.IInvalidateEvent[] = []
    invB.subscribe(() => {
      throw new Error('engine A handler is broken')
    })
    invB.subscribe((e) => received.push(e))

    invA.publish({ kind: 'all' })
    b.publish(a.published[0]!)

    expect(received).toEqual([{ kind: 'all' }])
  })

  it('does not let the throw escape into the client dispatch', () => {
    const { a, b, invA, invB } = wired()
    invB.subscribe(() => {
      throw new Error('boom')
    })
    invA.publish({ kind: 'all' })
    expect(() => b.publish(a.published[0]!)).not.toThrow()
  })

  it('reports the swallowed handler error', () => {
    const { a, b, invA, invB } = wired()
    invB.subscribe(() => {
      throw new Error('boom')
    })
    invA.publish({ kind: 'all' })
    b.publish(a.published[0]!)
    const msgs = errSpy.mock.calls.map((c: unknown[]) => String(c[0] ?? ''))
    expect(
      msgs.some((m: string) => m.includes('[@gentleduck/iam:invalidator:redis]') && m.includes('handler threw')),
    ).toBe(true)
  })

  // Control: a handler registered before the thrower still runs, so the test
  // above is about isolation and not about ordering.
  it('delivers to an earlier handler too', () => {
    const { a, b, invA, invB } = wired()
    const received: IamEngineTypes.IInvalidateEvent[] = []
    invB.subscribe((e) => received.push(e))
    invB.subscribe(() => {
      throw new Error('boom')
    })
    invA.publish({ kind: 'all' })
    b.publish(a.published[0]!)
    expect(received).toEqual([{ kind: 'all' }])
  })

  // Control: with no thrower nothing is logged, so the assertion above is not
  // matching an unrelated warning.
  it('logs nothing when every handler succeeds', () => {
    const { a, b, invA, invB } = wired()
    invB.subscribe(() => {})
    invA.publish({ kind: 'all' })
    b.publish(a.published[0]!)
    expect(errSpy).not.toHaveBeenCalled()
  })
})

// SECURITY: the bus brings an invalidator's own message back with its own id, which it drops. Engines that share one
// invalidator therefore never heard each other: a role revoked through one engine stayed granted in the other until
// its cache expired.
describe('engines that share one invalidator hear each other', () => {
  it('a published event reaches every handler on the invalidator once, without the bus', () => {
    const bus = makeBus()
    const inv = createIamRedisInvalidator({ channel: `t-share-${Math.random()}`, client: bus.client, secret: 'k' })
    const first: IamEngineTypes.IInvalidateEvent[] = []
    const second: IamEngineTypes.IInvalidateEvent[] = []
    inv.subscribe((e) => first.push(e))
    inv.subscribe((e) => second.push(e))

    inv.publish({ kind: 'subject', subjectId: 'u1' })
    expect([first, second]).toEqual([[{ kind: 'subject', subjectId: 'u1' }], [{ kind: 'subject', subjectId: 'u1' }]])

    // The bus echo of the same message is still dropped, so nobody hears it twice.
    bus.publish(bus.published[0]!)
    expect([first.length, second.length]).toEqual([1, 1])
  })

  it.each([
    ['signed', 'k'],
    ['unsigned', null],
  ])('%s: a role revoked through one engine is gone in the other at once', async (_label, secret) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const bus = makeBus()
      const inv = createIamRedisInvalidator({ channel: `t-share-${Math.random()}`, client: bus.client, secret })
      const adapter = new IamMemoryAdapter({
        assignments: { mallory: ['admin'] },
        roles: [{ id: 'admin', name: 'Admin', permissions: [{ action: 'delete', resource: 'post' }] }],
      })
      const a = new IamEngine({ adapter, cacheTTL: 3600, invalidator: inv })
      const b = new IamEngine({ adapter, cacheTTL: 3600, invalidator: inv })
      const post = { attributes: {}, type: 'post' as const }
      expect(await b.can('mallory', 'delete', post)).toBe(true)

      await a.admin.revokeRole('mallory', 'admin')

      expect(await a.can('mallory', 'delete', post)).toBe(false)
      expect(await b.can('mallory', 'delete', post)).toBe(false)
      a.dispose()
      b.dispose()
    } finally {
      warn.mockRestore()
    }
  })

  // Control: an engine on another invalidator hears the write only through the bus, as before.
  it('an engine on another invalidator hears it through the bus', async () => {
    const busA = makeBus()
    const busB = makeBus()
    const ch = `t-share-${Math.random()}`
    const adapter = new IamMemoryAdapter({
      assignments: { mallory: ['admin'] },
      roles: [{ id: 'admin', name: 'Admin', permissions: [{ action: 'delete', resource: 'post' }] }],
    })
    const a = new IamEngine({
      adapter,
      cacheTTL: 3600,
      invalidator: createIamRedisInvalidator({ channel: ch, client: busA.client, secret: 'k' }),
    })
    const b = new IamEngine({
      adapter,
      cacheTTL: 3600,
      invalidator: createIamRedisInvalidator({ channel: ch, client: busB.client, secret: 'k' }),
    })
    const post = { attributes: {}, type: 'post' as const }
    expect(await b.can('mallory', 'delete', post)).toBe(true)
    await a.admin.revokeRole('mallory', 'admin')
    expect(await b.can('mallory', 'delete', post)).toBe(true)
    busB.publish(busA.published[0]!)
    expect(await b.can('mallory', 'delete', post)).toBe(false)
  })
})

// The invalidator hands what an engine publishes to every engine on it, the one that published included. That engine
// had cleared its caches already, so it cleared them a second time, and the second clear of a role, with the role list
// gone, dropped every cached subject rather than the holders of that role.
describe('the engine that publishes an invalidation', () => {
  /** A store that counts the subject reads it answers. */
  function counted() {
    const adapter = new IamMemoryAdapter({
      assignments: { u1: ['viewer'], u2: ['editor'] },
      roles: [
        { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
        { id: 'editor', name: 'Editor', permissions: [{ action: 'update', resource: 'post' }] },
      ],
    })
    const reads: string[] = []
    const getSubjectRoles = adapter.getSubjectRoles.bind(adapter)
    adapter.getSubjectRoles = (subjectId) => {
      reads.push(subjectId)
      return getSubjectRoles(subjectId)
    }
    return { adapter, reads }
  }
  const post = { attributes: {}, type: 'post' as const }

  it('clears once: a subject that holds no role the write touched stays cached', async () => {
    const bus = makeBus()
    const inv = createIamRedisInvalidator({ channel: `t-own-${Math.random()}`, client: bus.client, secret: 'k' })
    const { adapter, reads } = counted()
    const writer = new IamEngine({ adapter, cacheTTL: 3600, invalidator: inv })
    const peer = new IamEngine({ adapter, cacheTTL: 3600, invalidator: inv })
    expect(await writer.can('u1', 'read', post)).toBe(true)
    expect(await writer.can('u2', 'update', post)).toBe(true)
    expect(await peer.can('u2', 'update', post)).toBe(true)
    reads.length = 0

    writer.cache.invalidateRoles('editor')

    expect(await writer.can('u1', 'read', post)).toBe(true)
    expect(reads).toEqual([])
    // The other engine on the invalidator still hears it, and the bus still carries it to the peers.
    expect(await writer.can('u2', 'update', post)).toBe(true)
    expect(await peer.can('u2', 'update', post)).toBe(true)
    expect(reads).toEqual(['u2', 'u2'])
    expect(bus.published).toHaveLength(1)
    writer.dispose()
    peer.dispose()
  })

  it('still applies an event of the same kind another engine publishes', async () => {
    const bus = makeBus()
    const inv = createIamRedisInvalidator({ channel: `t-own-${Math.random()}`, client: bus.client, secret: 'k' })
    const { adapter } = counted()
    const writer = new IamEngine({ adapter, cacheTTL: 3600, invalidator: inv })
    const peer = new IamEngine({ adapter, cacheTTL: 3600, invalidator: inv })
    expect(await writer.can('u2', 'update', post)).toBe(true)
    await adapter.revokeRole('u2', 'editor')

    peer.cache.invalidateSubject('u2')

    expect(await writer.can('u2', 'update', post)).toBe(false)
    writer.dispose()
    peer.dispose()
  })
})
