import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createIamRedisInvalidator, type IamRedisInvalidator } from '../index'

/** Pub/sub stub whose `publish` always throws, simulating a Redis outage. */
function makeFailingBus(thrown: unknown): IamRedisInvalidator.IPubSubLike {
  return {
    publish() {
      throw thrown
    },
    subscribe() {},
    unsubscribe() {},
  }
}

function uniqueChannel(): string {
  return `t-pubfail-${Math.random().toString(36).slice(2)}`
}

describe('createIamRedisInvalidator publish failure', () => {
  let warnSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
  })

  afterEach(() => {
    warnSpy.mockRestore()
  })

  it('routes a publish failure to onPublishError with the effective channel', () => {
    const channel = uniqueChannel()
    const boom = new Error('READONLY You cannot write against a read only replica')
    const seen: Array<{ message: string; channel: string }> = []
    const inv = createIamRedisInvalidator({
      channel,
      client: makeFailingBus(boom),
      onPublishError: (err, ch) => seen.push({ channel: ch, message: err.message }),
      secret: 'shared-secret',
    })

    inv.publish({ kind: 'all' })

    expect(seen).toEqual([{ channel, message: boom.message }])
  })

  it('does not throw to the caller - a lost broadcast must not fail the local mutation', () => {
    const inv = createIamRedisInvalidator({
      channel: uniqueChannel(),
      client: makeFailingBus(new Error('connection lost')),
      secret: 'shared-secret',
    })
    expect(() => inv.publish({ kind: 'subject', subjectId: 'user-1' })).not.toThrow()
  })

  it('wraps a non-Error thrown value before handing it to onPublishError', () => {
    const seen: Error[] = []
    const inv = createIamRedisInvalidator({
      channel: uniqueChannel(),
      client: makeFailingBus('string failure'),
      onPublishError: (err) => seen.push(err),
      secret: 'shared-secret',
    })

    inv.publish({ kind: 'policies' })

    expect(seen).toHaveLength(1)
    expect(seen[0]).toBeInstanceOf(Error)
    expect(seen[0]?.message).toBe('string failure')
  })

  it('warns when no onPublishError hook is configured (failure is never silent)', () => {
    const channel = uniqueChannel()
    const inv = createIamRedisInvalidator({
      channel,
      client: makeFailingBus(new Error('connection lost')),
      secret: 'shared-secret',
    })

    inv.publish({ kind: 'all' })

    const warns = (warnSpy.mock.calls ?? []).map((c: unknown[]) => String(c[0]))
    expect(warns.some((w: string) => w.includes(channel) && /publish failed/.test(w))).toBe(true)
  })

  it('does not warn when the operator supplied a hook (no double reporting)', () => {
    const channel = uniqueChannel()
    const inv = createIamRedisInvalidator({
      channel,
      client: makeFailingBus(new Error('connection lost')),
      onPublishError: () => {},
      secret: 'shared-secret',
    })

    inv.publish({ kind: 'all' })

    const warns = (warnSpy.mock.calls ?? []).map((c: unknown[]) => String(c[0]))
    expect(warns.some((w: string) => w.includes(channel))).toBe(false)
  })

  it('stays fail-soft when the onPublishError hook itself throws', () => {
    const inv = createIamRedisInvalidator({
      channel: uniqueChannel(),
      client: makeFailingBus(new Error('connection lost')),
      onPublishError: () => {
        throw new Error('operator hook blew up')
      },
      secret: 'shared-secret',
    })
    expect(() => inv.publish({ kind: 'all' })).not.toThrow()
  })

  it('reports the tenant-namespaced channel, not the base channel', () => {
    const channel = uniqueChannel()
    const seen: string[] = []
    const inv = createIamRedisInvalidator({
      channel,
      client: makeFailingBus(new Error('connection lost')),
      onPublishError: (_err, ch) => seen.push(ch),
      secret: 'shared-secret',
      tenantId: 'acme',
    })

    inv.publish({ kind: 'all' })

    expect(seen).toEqual([`${channel}:tenant:acme`])
  })
})

// A hook's type is `=> void`, which an async function is too, and the docs' arrow samples return the alert client's
// promise. A throw was caught, but a promise that rejected was left unhandled, which ends the process on Node and Deno.
describe('an operator hook whose promise rejects', () => {
  /** A promise-like that rejects at once, and records whether anyone handled the rejection. */
  function rejecting(reason: Error) {
    const seen = { handled: false }
    const thenable = {
      // biome-ignore lint/suspicious/noThenProperty: a promise-like is what a hook may return
      then(_onFulfilled?: unknown, onRejected?: (reason: unknown) => unknown) {
        if (typeof onRejected === 'function') {
          seen.handled = true
          onRejected(reason)
        }
        return thenable
      },
    }
    return { seen, thenable }
  }

  let errorSpy: ReturnType<typeof vi.spyOn>
  let warnSpy: ReturnType<typeof vi.spyOn>
  beforeEach(() => {
    errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
  })
  afterEach(() => {
    errorSpy.mockRestore()
    warnSpy.mockRestore()
  })

  const logged = (): string[] => errorSpy.mock.calls.map((args: unknown[]) => args.map(String).join(' '))

  it('onPublishError: is handled, and logged', () => {
    const { seen, thenable } = rejecting(new Error('pager down'))
    const inv = createIamRedisInvalidator({
      channel: uniqueChannel(),
      client: makeFailingBus(new Error('connection lost')),
      onPublishError: () => thenable as unknown as void,
      secret: 'k',
    })
    inv.publish({ kind: 'all' })
    expect(seen.handled).toBe(true)
    expect(logged().some((line) => line.includes('onPublishError') && line.includes('pager down'))).toBe(true)
  })

  it('onSubscribeError: is handled, and logged', () => {
    const { seen, thenable } = rejecting(new Error('pager down'))
    const inv = createIamRedisInvalidator({
      channel: uniqueChannel(),
      client: {
        publish() {},
        subscribe() {
          throw new Error('NOPERM')
        },
      },
      onSubscribeError: () => thenable as unknown as void,
      secret: 'k',
    })
    inv.subscribe(() => {})
    expect(seen.handled).toBe(true)
    expect(logged().some((line) => line.includes('onSubscribeError') && line.includes('pager down'))).toBe(true)
  })

  it('onMessageDropped: is handled, and logged', () => {
    const { seen, thenable } = rejecting(new Error('pager down'))
    let deliver: (message: string) => void = () => {}
    const inv = createIamRedisInvalidator({
      channel: uniqueChannel(),
      client: {
        publish() {},
        subscribe(_channel, handler) {
          deliver = handler
        },
      },
      onMessageDropped: () => thenable as unknown as void,
      secret: 'k',
    })
    inv.subscribe(() => {})
    deliver('not an envelope')
    expect(seen.handled).toBe(true)
    expect(logged().some((line) => line.includes('onMessageDropped') && line.includes('pager down'))).toBe(true)
  })

  it('a hook whose then cannot be read is left alone, and still counts as the hook', () => {
    const hostile = {
      get then(): never {
        throw new Error('no then')
      },
    }
    const inv = createIamRedisInvalidator({
      channel: uniqueChannel(),
      client: makeFailingBus(new Error('connection lost')),
      onPublishError: () => hostile as unknown as void,
      secret: 'k',
    })
    expect(() => inv.publish({ kind: 'all' })).not.toThrow()
    expect(warnSpy).not.toHaveBeenCalled()
  })
})
