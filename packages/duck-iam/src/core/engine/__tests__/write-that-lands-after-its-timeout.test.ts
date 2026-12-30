import { describe, expect, it, vi } from 'vitest'
import { IamHttpAdapter } from '../../../adapters/http'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { throwIamError } from '../../errors'
import type { AccessControl, IamAdapter } from '../../types'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

// `adapterTimeoutMs` bounds how long the caller waits, not how long the store takes. A write that lands after the
// race has already rejected used to skip its own invalidation, so the revoked grant answered from cache until the
// TTL expired - the store said no and the engine said yes.

const POST = { attributes: {}, id: 'p1', type: 'post' }
const ROLES: AccessControl.IRole[] = [
  { id: 'reader', name: 'R', permissions: [{ action: 'read', resource: 'post' }] },
  { id: 'writer', name: 'W', permissions: [{ action: 'delete', resource: 'post' }] },
]
const POLICY: AccessControl.IPolicy = {
  algorithm: 'deny-overrides',
  id: 'blocker',
  name: 'blocker',
  rules: [{ actions: ['delete'], conditions: { all: [] }, effect: 'deny', id: 'd', priority: 1, resources: ['post'] }],
}

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms))
const LATE = 60
const TIMEOUT = 15

/** The real write runs, then the call resolves late - a store that finished after the caller stopped waiting. */
function lateAdapter(
  method: string,
  seed: ConstructorParameters<typeof IamMemoryAdapter>[0],
): IamAdapter.IAdapter<string, string, string, string> {
  const inner = new IamMemoryAdapter(seed)
  return new Proxy(inner, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver)
      if (prop !== method || typeof value !== 'function') return value
      return async (...args: unknown[]) => {
        const out = await Reflect.apply(value, inner, args)
        await sleep(LATE)
        return out
      }
    },
  })
}

function engineOver(adapter: IamAdapter.IAdapter<string, string, string, string>, timeoutMs = TIMEOUT) {
  const events: string[] = []
  const engine = new IamEngine({
    adapter,
    adapterTimeoutMs: timeoutMs,
    hooks: { onMutation: (e: { type: string }) => void events.push(e.type) },
    mode: 'production',
  })
  return { engine, events }
}

/** Runs the write, swallows the timeout, and waits for the store to finish. */
async function timeOutOn(write: () => Promise<unknown>): Promise<string> {
  let message = '<resolved>'
  try {
    await write()
  } catch (err) {
    message = (err as Error).message
  }
  await sleep(LATE)
  return message
}

describe('a write that lands after its own timeout', () => {
  it('denies after a revoke that landed late, instead of serving the revoked grant from cache', async () => {
    const adapter = lateAdapter('revokeRole', { assignments: { u1: ['writer'] }, policies: [], roles: ROLES })
    const { engine, events } = engineOver(adapter)
    expect(await engine.can('u1', 'delete', POST)).toBe(true)

    const message = await timeOutOn(() => engine.admin.revokeRole('u1', 'writer'))
    expect(message).toContain('timed out')
    expect(await adapter.getSubjectRoles('u1')).toEqual([])
    expect(await engine.can('u1', 'delete', POST)).toBe(false)
    // The write's outcome was unknown, so nothing is claimed about it: invalidation is safe to do speculatively,
    // an audit event is not.
    expect(events).toEqual([])
  })

  it('denies after a fast revoke too, so the case above is not passing for want of a grant', async () => {
    const adapter = lateAdapter('revokeRole', { assignments: { u1: ['writer'] }, policies: [], roles: ROLES })
    const { engine, events } = engineOver(adapter, 5000)
    expect(await engine.can('u1', 'delete', POST)).toBe(true)
    await engine.admin.revokeRole('u1', 'writer')
    expect(await engine.can('u1', 'delete', POST)).toBe(false)
    expect(events).toEqual(['role.revoked'])
  })

  it('still allows when the write truly did not land, so the invalidation alone decides nothing', async () => {
    const inner = new IamMemoryAdapter({ assignments: { u1: ['writer'] }, policies: [], roles: ROLES })
    const adapter = new Proxy(inner, {
      get(target, prop, receiver) {
        if (prop === 'revokeRole') {
          return async () => {
            throw new Error('store unreachable')
          }
        }
        return Reflect.get(target, prop, receiver)
      },
    })
    const { engine } = engineOver(adapter)
    expect(await engine.can('u1', 'delete', POST)).toBe(true)
    expect(await timeOutOn(() => engine.admin.revokeRole('u1', 'writer'))).toBe('store unreachable')
    expect(await engine.can('u1', 'delete', POST)).toBe(true)
  })

  it('sees a grant that landed late', async () => {
    const adapter = lateAdapter('assignRole', { assignments: {}, policies: [], roles: ROLES })
    const { engine } = engineOver(adapter)
    expect(await engine.can('u1', 'delete', POST)).toBe(false)
    expect(await timeOutOn(() => engine.admin.assignRole('u1', 'writer'))).toContain('timed out')
    expect(await engine.can('u1', 'delete', POST)).toBe(true)
  })

  it('applies a deny policy that landed late', async () => {
    const adapter = lateAdapter('savePolicy', { assignments: { u1: ['writer'] }, policies: [], roles: ROLES })
    const { engine } = engineOver(adapter)
    expect(await engine.can('u1', 'delete', POST)).toBe(true)
    expect(await timeOutOn(() => engine.admin.savePolicy(POLICY))).toContain('timed out')
    expect(await engine.can('u1', 'delete', POST)).toBe(false)
  })

  it('drops a deny policy that was deleted late', async () => {
    const adapter = lateAdapter('deletePolicy', { assignments: { u1: ['writer'] }, policies: [POLICY], roles: ROLES })
    const { engine } = engineOver(adapter)
    expect(await engine.can('u1', 'delete', POST)).toBe(false)
    expect(await timeOutOn(() => engine.admin.deletePolicy('blocker'))).toContain('timed out')
    expect(await engine.can('u1', 'delete', POST)).toBe(true)
  })

  it('applies a role whose permissions were narrowed late', async () => {
    const adapter = lateAdapter('saveRole', { assignments: { u1: ['writer'] }, policies: [], roles: ROLES })
    const { engine } = engineOver(adapter)
    expect(await engine.can('u1', 'delete', POST)).toBe(true)
    const narrowed: AccessControl.IRole = { id: 'writer', name: 'W', permissions: [] }
    expect(await timeOutOn(() => engine.admin.saveRole(narrowed))).toContain('timed out')
    expect(await engine.can('u1', 'delete', POST)).toBe(false)
  })

  it('applies a role deleted late, including for a subject that held it by inheritance', async () => {
    const chain: AccessControl.IRole[] = [
      { id: 'base', name: 'B', permissions: [{ action: 'delete', resource: 'post' }] },
      { id: 'mid', inherits: ['base'], name: 'M', permissions: [] },
    ]
    const adapter = lateAdapter('deleteRole', { assignments: { u1: ['mid'] }, policies: [], roles: chain })
    const { engine } = engineOver(adapter)
    expect(await engine.can('u1', 'delete', POST)).toBe(true)
    expect(await timeOutOn(() => engine.admin.deleteRole('base'))).toContain('timed out')
    expect(await engine.can('u1', 'delete', POST)).toBe(false)
  })

  it('reflects the store after a scope move that landed late', async () => {
    const scoped: AccessControl.IRole[] = [
      { id: 'writer', name: 'W', permissions: [{ action: 'delete', resource: 'post' }] },
    ]
    const adapter = lateAdapter('updateAssignmentScope', { assignments: {}, policies: [], roles: scoped })
    await adapter.assignRole('u1', 'writer', 'org-1')
    const { engine } = engineOver(adapter)
    expect(await engine.can('u1', 'delete', POST, undefined, 'org-1')).toBe(true)

    const message = await timeOutOn(() => engine.admin.updateAssignmentScope('u1', 'writer', 'org-1', 'org-2'))
    expect(message).toContain('timed out')
    expect(await adapter.getSubjectScopedRoles?.('u1')).toEqual([{ role: 'writer', scope: 'org-2' }])
    expect(await engine.can('u1', 'delete', POST, undefined, 'org-1')).toBe(false)
    expect(await engine.can('u1', 'delete', POST, undefined, 'org-2')).toBe(true)
  })

  it('reflects the store when a read lands before the emulated move\u2019s assign, which lands late', async () => {
    // A concurrent request fills the cache with "not held at org-2" before the assign, and the assign that lands
    // after its timeout is the only thing that can correct it.
    const scoped: AccessControl.IRole[] = [
      { id: 'writer', name: 'W', permissions: [{ action: 'delete', resource: 'post' }] },
    ]
    const inner = new IamMemoryAdapter({ assignments: {}, policies: [], roles: scoped })
    await inner.assignRole('u1', 'writer', 'org-1')
    let readDuringMove: (() => Promise<unknown>) | null = null
    const adapter = new Proxy(inner, {
      get(target, prop, receiver) {
        if (prop === 'updateAssignmentScope') return undefined
        const value = Reflect.get(target, prop, receiver)
        if (prop !== 'assignRole' || typeof value !== 'function') return value
        return async (...args: unknown[]) => {
          await readDuringMove?.()
          const out = await Reflect.apply(value, inner, args)
          await sleep(LATE)
          return out
        }
      },
    })
    const { engine } = engineOver(adapter)
    expect(await engine.can('u1', 'delete', POST, undefined, 'org-1')).toBe(true)
    readDuringMove = () => engine.can('u1', 'delete', POST, undefined, 'org-2')

    expect(await timeOutOn(() => engine.admin.updateAssignmentScope('u1', 'writer', 'org-1', 'org-2'))).toBe(
      // The assign timed out and may land, so the old grant is kept and the move is unsettled.
      'IAM_ENGINE_SCOPE_MOVE_FAILED',
    )
    expect(await adapter.getSubjectScopedRoles?.('u1')).toEqual([
      { role: 'writer', scope: 'org-1' },
      { role: 'writer', scope: 'org-2' },
    ])
    expect(await engine.can('u1', 'delete', POST, undefined, 'org-2')).toBe(true)
  })

  it('reflects the store when the emulated move times out on the revoke itself', async () => {
    const scoped: AccessControl.IRole[] = [
      { id: 'writer', name: 'W', permissions: [{ action: 'delete', resource: 'post' }] },
    ]
    const late = lateAdapter('revokeRole', { assignments: {}, policies: [], roles: scoped })
    await late.assignRole('u1', 'writer', 'org-1')
    const adapter = new Proxy(late, {
      get: (target, prop, receiver) =>
        prop === 'updateAssignmentScope' ? undefined : Reflect.get(target, prop, receiver),
    })
    const { engine } = engineOver(adapter)
    expect(await engine.can('u1', 'delete', POST, undefined, 'org-1')).toBe(true)

    // The revoke timed out, so the grant is read again. It is gone, which only a revoke that landed explains, so the
    // move goes on. Stopped there, the subject held neither grant, and the error said nothing of the revoke.
    expect(await timeOutOn(() => engine.admin.updateAssignmentScope('u1', 'writer', 'org-1', 'org-2'))).toBe(
      '<resolved>',
    )
    expect(await adapter.getSubjectScopedRoles?.('u1')).toEqual([{ role: 'writer', scope: 'org-2' }])
    expect(await engine.can('u1', 'delete', POST, undefined, 'org-1')).toBe(false)
    expect(await engine.can('u1', 'delete', POST, undefined, 'org-2')).toBe(true)
  })

  it('reflects the store when the emulated move times out on the assign, which lands late', async () => {
    const scoped: AccessControl.IRole[] = [
      { id: 'writer', name: 'W', permissions: [{ action: 'delete', resource: 'post' }] },
    ]
    const late = lateAdapter('assignRole', { assignments: {}, policies: [], roles: scoped })
    await late.assignRole('u1', 'writer', 'org-1')
    // Without `updateAssignmentScope` the admin emulates the move as assign + revoke; the assign's fate is unknown,
    // so the old grant is kept.
    const adapter = new Proxy(late, {
      get: (target, prop, receiver) =>
        prop === 'updateAssignmentScope' ? undefined : Reflect.get(target, prop, receiver),
    })
    const { engine } = engineOver(adapter)
    expect(await engine.can('u1', 'delete', POST, undefined, 'org-1')).toBe(true)

    const message = await timeOutOn(() => engine.admin.updateAssignmentScope('u1', 'writer', 'org-1', 'org-2'))
    expect(message).toBe('IAM_ENGINE_SCOPE_MOVE_FAILED')
    expect(await adapter.getSubjectScopedRoles?.('u1')).toEqual([
      { role: 'writer', scope: 'org-1' },
      { role: 'writer', scope: 'org-2' },
    ])
    expect(await engine.can('u1', 'delete', POST, undefined, 'org-1')).toBe(true)
    expect(await engine.can('u1', 'delete', POST, undefined, 'org-2')).toBe(true)
  })
})

/** An invalidation bus in memory: every engine on it hears what any of them publishes. */
function bus(): { invalidator: () => IamEngineTypes.IInvalidator; published: IamEngineTypes.IInvalidateEvent[] } {
  const handlers: ((event: IamEngineTypes.IInvalidateEvent) => void)[] = []
  const published: IamEngineTypes.IInvalidateEvent[] = []
  return {
    invalidator: () => ({
      publish: (event) => {
        published.push(event)
        for (const handler of handlers) handler(event)
      },
      subscribe: (handler) => {
        handlers.push(handler)
        return () => {}
      },
    }),
    published,
  }
}

// SECURITY: the engine clears its caches and publishes when the call times out. A check run before the write lands
// then caches the old answer again, on this engine and on every engine that heard the event, until the TTL ends: for
// a revoke, the grant is kept. So a call that timed out clears them and publishes again once it settles.
describe('a write that lands after its timeout, past a check that cached the old answer', () => {
  it.each(['resolves', 'rejects'] as const)(
    'drops a revoked grant here and on an engine that listens, once the revoke lands and %s',
    async (outcome) => {
      const store = new IamMemoryAdapter({ assignments: { u1: ['writer'] }, policies: [], roles: ROLES })
      let land = (): void => {}
      const gate = new Promise<void>((resolve) => {
        land = resolve
      })
      // The store applies the revoke only when the test lets it, well after the caller stopped waiting.
      const slow = new Proxy(store, {
        get(target, prop, receiver) {
          const value = Reflect.get(target, prop, receiver)
          if (prop !== 'revokeRole' || typeof value !== 'function') return value
          return async (...args: unknown[]) => {
            await gate
            await Reflect.apply(value, store, args)
            if (outcome === 'rejects') throw new Error('connection reset after the write')
          }
        },
      })
      const { invalidator, published } = bus()
      const local = new IamEngine({
        adapter: slow,
        adapterTimeoutMs: TIMEOUT,
        cacheTTL: 60_000,
        invalidator: invalidator(),
        mode: 'production',
      })
      const peer = new IamEngine({ adapter: store, cacheTTL: 60_000, invalidator: invalidator(), mode: 'production' })
      expect(await peer.can('u1', 'delete', POST)).toBe(true)

      await expect(local.admin.revokeRole('u1', 'writer')).rejects.toThrow('timed out')
      // Before it lands, both engines read the grant again, and cache it.
      expect(await local.can('u1', 'delete', POST)).toBe(true)
      expect(await peer.can('u1', 'delete', POST)).toBe(true)
      const publishedAtTimeout = published.length

      land()
      await sleep(LATE)
      expect(await store.getSubjectRoles('u1')).toEqual([])
      expect({ local: await local.can('u1', 'delete', POST), peer: await peer.can('u1', 'delete', POST) }).toEqual({
        local: false,
        peer: false,
      })
      expect(published.length).toBeGreaterThan(publishedAtTimeout)
    },
  )
})

/**
 * An HTTP store that applies a revoke `applyMs` after it gets one, whatever the client does by then. `answer` is what
 * it sends back: an answer once the revoke is applied, a 503 at once as a gateway that gave up on its store does, none
 * at all, or a 404, which refuses the revoke and applies nothing.
 */
function slowStore(applyMs: number, answer: 'when-applied' | 'never' | 503 | 404) {
  const held = new Map([['u1', new Set(['writer'])]])
  const json = (body: unknown, status = 200): Response => Response.json(body, { status })
  const fetch = async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
    const { pathname } = new URL(String(input))
    if (init.method === 'DELETE') {
      if (answer === 404) return json({ error: 'no such grant' }, 404)
      const [, , subject = '', , role = ''] = pathname.split('/')
      setTimeout(() => held.get(subject)?.delete(decodeURIComponent(role)), applyMs)
      if (answer === 503) return json({ error: 'the store did not answer in time' }, 503)
      return new Promise<Response>((resolve, reject) => {
        if (answer === 'never') return
        const timer = setTimeout(() => resolve(json({})), applyMs + 1)
        init.signal?.addEventListener('abort', () => {
          clearTimeout(timer)
          reject(init.signal?.reason)
        })
      })
    }
    if (pathname === '/policies') return json([])
    if (pathname === '/roles') return json(ROLES)
    const route = pathname.match(/^\/subjects\/([^/]+)\/(roles|scoped-roles|attributes)$/)
    if (route?.[2] === 'roles') return json([...(held.get(route[1] ?? '') ?? [])])
    if (route?.[2] === 'scoped-roles') return json([])
    if (route?.[2] === 'attributes') return json({})
    return json({}, 404)
  }
  return { fetch, held }
}

// SECURITY: an adapter that gives up on a write itself rejects before the engine's timer runs out, so the engine never
// sees a timeout and clears nothing when the write lands: the HTTP adapter's default `timeoutMs` of 5,000 ties the
// default `adapterTimeoutMs` and wins when `headers` is not a function, and any shorter `timeoutMs` wins. It sends a
// write again only when it cannot have reached the server, such as on a refused connection, and never after a timeout,
// whatever `retries` says. The store may still apply the write, and the grant it revokes stays cached on every engine
// until `cacheTTL` ends. So a write that fails with no coded refusal is followed by one more clear, twice
// `adapterTimeoutMs` later.
describe('a write the store applies after the adapter gave up on it', () => {
  const T = 40
  const CASES = [
    {
      applyMs: 60,
      answer: 'when-applied',
      checkAt: [41],
      http: { retries: 0, timeoutMs: T },
      name: 'its own timeout is adapterTimeoutMs, and it wins the tie',
      settledAt: 41,
    },
    // The adapter gives up when its one attempt times out, at 10 ms: `retries: 1` does not send the write again. The
    // check at 25 caches the grant again, and the clear twice adapterTimeoutMs after the failure, at 90 ms, drops it.
    {
      applyMs: 60,
      answer: 'when-applied',
      checkAt: [25],
      http: { backoffMs: 1, retries: 1, timeoutMs: 10 },
      name: 'its timeoutMs is shorter than adapterTimeoutMs, whatever retries says',
      settledAt: 25,
    },
    {
      applyMs: 60,
      answer: 503,
      checkAt: [1],
      http: { retries: 0 },
      name: 'a gateway answers 503 at once',
      settledAt: 1,
    },
    // The engine times out first. The adapter gives up when its one attempt times out, at 50 ms: a write that timed out
    // is not sent again, whatever `retries` says. The store applies the revoke after that, inside the grace clear.
    {
      applyMs: 100,
      answer: 'when-applied',
      checkAt: [41, 70],
      http: { backoffMs: 1, retries: 2, timeoutMs: 50 },
      name: 'it gives up after the engine did',
      settledAt: 50,
    },
    {
      applyMs: 60,
      answer: 'never',
      checkAt: [41],
      http: { retries: 0, timeoutMs: 0 },
      name: 'it never answers',
      settledAt: T,
    },
    // The adapter gives up first, at 30 ms. The store applies the revoke at 90: more than adapterTimeoutMs after that,
    // and within three times adapterTimeoutMs of when the write went out, as the docs allow it. The check at 80 caches
    // the grant again, so the clear twice adapterTimeoutMs after the failure, at 110 ms, is the one that drops it.
    {
      applyMs: 90,
      answer: 'when-applied',
      checkAt: [25, 80],
      http: { retries: 0, timeoutMs: 30 },
      name: 'it gives up first, and the store applies the write more than adapterTimeoutMs after that',
      settledAt: 30,
    },
    // The engine times out first, at 40 ms, and clears again at 120. Its signal aborts then, but the request is on the
    // wire, so the adapter goes on until its own timeout, at 150, and the store applies the revoke at 200. The check at
    // 170 reads the grant, which the store still holds, and caches it. A failure that settles late gets a clear of its
    // own twice adapterTimeoutMs later, at 230 ms, which drops it.
    {
      applyMs: 200,
      answer: 'when-applied',
      checkAt: [41, 170],
      http: { retries: 0, timeoutMs: 150 },
      name: 'its own timeout is longer than adapterTimeoutMs, and it gives up before the store applies',
      settledAt: 150,
    },
  ] as const

  it.each(CASES)('drops the grant on both engines once the store applies it: $name', async (c) => {
    vi.useFakeTimers()
    try {
      const store = slowStore(c.applyMs, c.answer)
      const http = (config: { backoffMs?: number; retries: number; timeoutMs?: number }) =>
        new IamHttpAdapter({ baseUrl: 'https://iam.test', circuitBreakerThreshold: 100, fetch: store.fetch, ...config })
      const { invalidator } = bus()
      const local = new IamEngine({
        adapter: http(c.http),
        adapterTimeoutMs: T,
        cacheTTL: 60_000,
        invalidator: invalidator(),
        mode: 'production',
      })
      const peer = new IamEngine({
        adapter: http({ retries: 0 }),
        cacheTTL: 60_000,
        invalidator: invalidator(),
        mode: 'production',
      })
      const both = async () => ({
        local: await local.can('u1', 'delete', POST),
        peer: await peer.can('u1', 'delete', POST),
      })
      expect(await both()).toEqual({ local: true, peer: true })

      const revoke = local.admin.revokeRole('u1', 'writer').then(
        () => 'resolved',
        () => 'rejected',
      )
      let now = 0
      const advanceTo = async (ms: number): Promise<void> => {
        await vi.advanceTimersByTimeAsync(ms - now)
        now = ms
      }
      // Each check before the store applies the revoke reads the grant again, and caches it.
      for (const at of c.checkAt) {
        await advanceTo(at)
        expect(await both()).toEqual({ local: true, peer: true })
      }
      expect(await revoke).toBe('rejected')
      await advanceTo(Math.max(c.applyMs, c.settledAt) + 1)
      expect(store.held.get('u1')?.has('writer')).toBe(false)

      await advanceTo(c.settledAt + 2 * T + 1)
      expect(await both()).toEqual({ local: false, peer: false })
    } finally {
      vi.useRealTimers()
    }
  })

  it('schedules nothing more for a coded refusal, which applied nothing', async () => {
    vi.useFakeTimers()
    try {
      const store = slowStore(0, 404)
      const { invalidator, published } = bus()
      const adapter = new IamHttpAdapter({ baseUrl: 'https://iam.test', fetch: store.fetch, retries: 0 })
      const engine = new IamEngine({ adapter, adapterTimeoutMs: T, invalidator: invalidator(), mode: 'production' })
      await expect(engine.admin.revokeRole('u1', 'writer')).rejects.toThrow('IAM_HTTP_RESPONSE_ERROR')
      const atRefusal = published.length
      await vi.advanceTimersByTimeAsync(4 * T)
      expect({ after: published.length, timers: vi.getTimerCount() }).toEqual({ after: atRefusal, timers: 0 })
    } finally {
      vi.useRealTimers()
    }
  })

  // The shipped HTTP adapter never ends a write with its code for retries used up, but an adapter of the app's own may,
  // and that code says nothing of whether the write went out.
  it('clears once more after a write that gave up with its retries used up, as the store may still apply it', async () => {
    vi.useFakeTimers()
    try {
      const adapter = revokeFailsWith(() => coded('IAM_HTTP_RETRY_EXHAUSTED'), 60)
      const { invalidator } = bus()
      const local = new IamEngine({
        adapter,
        adapterTimeoutMs: T,
        cacheTTL: 60_000,
        invalidator: invalidator(),
        mode: 'production',
      })
      const peer = new IamEngine({ adapter, cacheTTL: 60_000, invalidator: invalidator(), mode: 'production' })
      const both = async () => ({
        local: await local.can('u1', 'delete', POST),
        peer: await peer.can('u1', 'delete', POST),
      })
      expect(await both()).toEqual({ local: true, peer: true })
      await expect(local.admin.revokeRole('u1', 'writer')).rejects.toThrow('IAM_HTTP_RETRY_EXHAUSTED')
      // Before the store applies the revoke, at 60 ms, both read the grant again and cache it.
      await vi.advanceTimersByTimeAsync(25)
      expect(await both()).toEqual({ local: true, peer: true })
      await vi.advanceTimersByTimeAsync(2 * T + 1 - 25)
      expect(await both()).toEqual({ local: false, peer: false })
    } finally {
      vi.useRealTimers()
    }
  })

  // The 404 above is an HTTP answer, which the engine reads first. Any other coded error is a refusal too.
  it('schedules nothing more for a coded refusal that is not an HTTP answer', async () => {
    vi.useFakeTimers()
    try {
      const adapter = revokeFailsWith(() => coded('IAM_ENGINE_PARAM_INVALID'), null)
      const { invalidator, published } = bus()
      const engine = new IamEngine({ adapter, adapterTimeoutMs: T, invalidator: invalidator(), mode: 'production' })
      await expect(engine.admin.revokeRole('u1', 'writer')).rejects.toThrow('IAM_ENGINE_PARAM_INVALID')
      const atRefusal = published.length
      await vi.advanceTimersByTimeAsync(4 * T)
      expect({ after: published.length, timers: vi.getTimerCount() }).toEqual({ after: atRefusal, timers: 0 })
    } finally {
      vi.useRealTimers()
    }
  })
})

// SECURITY: on Workers a timer is dropped with the request that set it, so the clear twice `adapterTimeoutMs` after a
// failed write never ran there, and the revoked grant stayed cached until `cacheTTL` ended. The next read of the caches
// past that moment clears them as the timer would.
describe('the clear after a failed write, when its timer never runs', () => {
  const T = 40
  const ASKS = {
    can: (engine: IamEngine) => engine.can('u1', 'delete', POST),
    check: async (engine: IamEngine) => (await engine.check('u1', 'delete', POST)) === true,
    getEffectiveRoles: async (engine: IamEngine) => (await engine.getEffectiveRoles('u1')).includes('writer'),
    permissions: async (engine: IamEngine) =>
      Object.values(await engine.permissions('u1', [{ action: 'delete', resource: 'post' }])).every(Boolean),
  }

  it.each(Object.keys(ASKS) as (keyof typeof ASKS)[])(
    'happens at the next read past it, and goes to the peers: %s',
    async (ask) => {
      vi.useFakeTimers()
      try {
        const store = new IamMemoryAdapter({ assignments: { u1: ['writer'] }, roles: ROLES })
        // The store applies the revoke, but the adapter has given up on it: the write fails with no coded refusal.
        const adapter = new Proxy(store, {
          get: (target, prop, receiver) =>
            prop === 'revokeRole'
              ? async () => {
                  throw new Error('socket hang up')
                }
              : Reflect.get(target, prop, receiver),
        })
        const { invalidator, published } = bus()
        const engine = new IamEngine({
          adapter,
          adapterTimeoutMs: T,
          cacheTTL: 60_000,
          invalidator: invalidator(),
          mode: 'production',
        })
        expect(await ASKS[ask](engine)).toBe(true)
        await expect(engine.admin.revokeRole('u1', 'writer')).rejects.toThrow('socket hang up')
        // Dropped with the request, as on Workers.
        vi.clearAllTimers()
        await vi.advanceTimersByTimeAsync(T)
        // Read again and cached before the store applies the revoke.
        expect(await ASKS[ask](engine)).toBe(true)
        await store.revokeRole('u1', 'writer')
        const before = published.length
        await vi.advanceTimersByTimeAsync(T + 1)
        expect(await ASKS[ask](engine)).toBe(false)
        expect(published.slice(before)).toEqual([{ kind: 'all' }])
      } finally {
        vi.useRealTimers()
      }
    },
  )

  // Past what `setTimeout` takes, a timer runs after 1 ms, so the clear came before the store could apply the write.
  it.each([2 ** 30 - 1, 2 ** 30, 2 ** 31 - 1])(
    'with adapterTimeoutMs %d, is refused or asks setTimeout for no more than it takes',
    async (adapterTimeoutMs) => {
      let engine: IamEngine
      try {
        engine = new IamEngine({
          adapter: revokeFailsWith(() => new Error('socket hang up'), null),
          adapterTimeoutMs,
          mode: 'production',
        })
      } catch (error) {
        expect(error).toMatchObject({ code: 'IAM_ENGINE_INVALID_CONFIG', meta: { field: 'adapterTimeoutMs' } })
        return
      }
      const delays: number[] = []
      const spy = vi.spyOn(globalThis, 'setTimeout').mockImplementation(((_run: () => void, ms?: number) => {
        delays.push(ms ?? 0)
        return { unref: () => {} }
      }) as unknown as typeof setTimeout)
      try {
        await engine.admin.revokeRole('u1', 'writer').catch(() => {})
      } finally {
        spy.mockRestore()
      }
      expect(delays).toContain(2 * adapterTimeoutMs)
      expect(Math.max(...delays)).toBeLessThanOrEqual(2 ** 31 - 1)
    },
  )
})

/** The coded error an adapter throws, as the HTTP and SQL adapters make it. */
function coded(code: 'IAM_HTTP_RETRY_EXHAUSTED' | 'IAM_ENGINE_PARAM_INVALID'): unknown {
  try {
    if (code === 'IAM_HTTP_RETRY_EXHAUSTED') throwIamError(code, { path: '/subjects/u1/roles/writer' })
    throwIamError(code, { name: 'roleId', reason: 'empty' })
  } catch (error) {
    return error
  }
}

/**
 * A store where `u1` holds `writer`, and whose `revokeRole` rejects at once with `error()`. It applies the revoke
 * `applyMs` later all the same, or never when that is `null`.
 */
function revokeFailsWith(
  error: () => unknown,
  applyMs: number | null,
): IamAdapter.IAdapter<string, string, string, string> {
  const inner = new IamMemoryAdapter({ assignments: { u1: ['writer'] }, roles: ROLES })
  return new Proxy(inner, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver)
      if (prop !== 'revokeRole' || typeof value !== 'function') return value
      return async (...args: unknown[]) => {
        if (applyMs !== null) setTimeout(() => void Reflect.apply(value, inner, args), applyMs)
        throw error()
      }
    },
  })
}

// With no timeout the admin call took the unbounded path, which handed back an adapter method's plain value, and an
// admin write over an adapter that answers synchronously rejected after it had landed.
describe('an admin write with adapterTimeoutMs 0 over an adapter that answers synchronously', () => {
  it('resolves once the write lands, and the check that follows sees it', async () => {
    const inner = new IamMemoryAdapter({ assignments: {}, policies: [POLICY], roles: ROLES })
    const held = new Map<string, string[]>()
    const adapter = new Proxy(inner, {
      get(target, prop, receiver) {
        if (prop === 'assignRole') {
          return (subjectId: string, roleId: string) => {
            held.set(subjectId, [...(held.get(subjectId) ?? []), roleId])
            void IamMemoryAdapter.prototype.assignRole.call(inner, subjectId, roleId)
          }
        }
        if (prop === 'revokeRole') {
          return (subjectId: string, roleId: string) => {
            held.set(
              subjectId,
              (held.get(subjectId) ?? []).filter((r) => r !== roleId),
            )
            void IamMemoryAdapter.prototype.revokeRole.call(inner, subjectId, roleId)
          }
        }
        return Reflect.get(target, prop, receiver)
      },
    })
    const engine = new IamEngine({ adapter, adapterTimeoutMs: 0, mode: 'production' })

    await expect(engine.admin.assignRole('u1', ROLES[0]?.id ?? '')).resolves.toBeUndefined()
    await expect(engine.admin.revokeRole('u1', ROLES[0]?.id ?? '')).resolves.toBeUndefined()
    expect(held.get('u1')).toEqual([])
  })
})

// SECURITY: the engine handed an admin write no signal, so the HTTP adapter sent a grant the engine had reported as
// timed out once its headers() answered, after the caller had already revoked it, and the grant was back in the store.
describe('an admin write the engine gave up on', () => {
  it('reaches the HTTP adapter with a signal that aborts at adapterTimeoutMs, so it is never sent', async () => {
    const fetch = vi.fn(async () => new Response(null, { status: 204 }))
    let answer: (headers: Record<string, string>) => void = () => {}
    const adapter = new IamHttpAdapter({
      baseUrl: 'https://iam.test',
      fetch,
      headers: () => new Promise<Record<string, string>>((resolve) => (answer = resolve)),
      timeoutMs: 0,
    })
    const engine = new IamEngine({ adapter, adapterTimeoutMs: TIMEOUT, mode: 'production' })
    await expect(engine.admin.assignRole('u1', 'writer')).rejects.toThrow(`timed out after ${TIMEOUT}ms`)
    answer({})
    await sleep(LATE)
    expect(fetch).not.toHaveBeenCalled()
  })

  it("reaches the adapter with the caller's signal, and is not started once that signal aborted", async () => {
    const seen: (AbortSignal | undefined)[] = []
    const inner = new IamMemoryAdapter({ roles: ROLES })
    // A store that holds the grant back until the write's signal aborts, as the HTTP adapter's request does.
    const adapter = new Proxy(inner, {
      get(target, prop, receiver) {
        const value = Reflect.get(target, prop, receiver)
        if (prop !== 'assignRole' || typeof value !== 'function') return value
        return (...args: unknown[]) => {
          const signal = (args[3] as IamAdapter.IAssignOptions | undefined)?.signal
          seen.push(signal)
          return new Promise((_, reject) => signal?.addEventListener('abort', () => reject(signal.reason)))
        }
      },
    })
    const engine = new IamEngine({ adapter, mode: 'production' })
    const ctrl = new AbortController()
    const write = engine.admin.assignRole('u1', 'writer', undefined, { signal: ctrl.signal })
    await sleep(5)
    ctrl.abort(new Error('gave up'))
    await expect(write).rejects.toThrow('gave up')
    expect(seen.map((signal) => signal?.aborted)).toEqual([true])
    await expect(engine.admin.assignRole('u1', 'reader', undefined, { signal: ctrl.signal })).rejects.toThrow('gave up')
    await expect(engine.admin.revokeRole('u1', 'writer', undefined, { signal: ctrl.signal })).rejects.toThrow('gave up')
    expect(seen).toHaveLength(1)
  })

  // SECURITY: the options were copied with the signal added by their own fields only, so an `expiresAt` a class getter or
  // a prototype gave was dropped, and the grant was written with no end.
  const end = new Date(Date.now() + 60_000)
  it.each([
    [
      'a class getter',
      () =>
        new (class {
          get expiresAt() {
            return end
          }
        })() as IamAdapter.IAssignOptions,
    ],
    ['a prototype', () => Object.create({ expiresAt: end }) as IamAdapter.IAssignOptions],
  ])('hands the adapter an expiresAt given through %s, beside the signal', async (_what, given) => {
    const seen: { expiresAt: unknown; signal: boolean }[] = []
    const inner = new IamMemoryAdapter({ roles: ROLES })
    const recording = new Proxy(inner, {
      get(target, prop, receiver) {
        const value = Reflect.get(target, prop, receiver)
        if (prop !== 'assignRole' || typeof value !== 'function') return value
        return async (...args: unknown[]) => {
          const opts = args[3] as IamAdapter.IAssignOptions | undefined
          seen.push({ expiresAt: opts?.expiresAt, signal: opts?.signal instanceof AbortSignal })
        }
      },
    })
    await new IamEngine({ adapter: recording, mode: 'production' }).admin.assignRole('u1', 'writer', undefined, given())
    expect(seen).toEqual([{ expiresAt: end, signal: true }])
    // A store that cannot end a grant refuses it, rather than keep it for good.
    const memory = new IamEngine({ adapter: inner, mode: 'production' })
    await expect(memory.admin.assignRole('u1', 'writer', undefined, given())).rejects.toMatchObject({
      code: 'IAM_ASSIGN_OPTIONS_UNSUPPORTED',
    })
    await expect(
      memory.admin.assignRoles([{ opts: given(), roleId: 'writer', subjectId: 'u1' }]),
    ).rejects.toMatchObject({
      code: 'IAM_ASSIGN_OPTIONS_UNSUPPORTED',
    })
    expect(await inner.getSubjectRoles('u1')).toEqual([])
  })

  it('refuses a signal that is no AbortSignal, before anything is written', async () => {
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: ROLES }), mode: 'production' })
    const signal = 'abort' as unknown as AbortSignal
    await expect(engine.admin.assignRole('u1', 'writer', undefined, { signal })).rejects.toMatchObject({
      code: 'IAM_VALIDATION_FAILED',
    })
    await expect(engine.admin.setAttributes('u1', { plan: 'pro' }, { signal })).rejects.toMatchObject({
      code: 'IAM_VALIDATION_FAILED',
    })
  })
})
