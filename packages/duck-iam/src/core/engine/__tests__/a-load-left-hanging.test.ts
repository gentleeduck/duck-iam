import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl, IamAdapter } from '../../types'
import { IamEngine } from '../engine'

// SECURITY: only the call that starts a load arms `adapterTimeoutMs`. One that joins it waited on the shared promise
// alone. On Workers the starter's timer goes with the request that set it, so a read that request left behind never
// settled, and every later check and `healthCheck()` in the isolate hung on it. A joiner now waits no longer than what
// is left of `adapterTimeoutMs`, and a load older than that is started again.

const T = 50
const READER: AccessControl.IRole = { id: 'reader', name: 'R', permissions: [{ action: 'read', resource: 'post' }] }
const POST = { attributes: {}, id: 'p1', type: 'post' }

/** A memory adapter whose first call of `method` never settles, as a read Workers dropped with its request. */
function firstCallHangs(method: 'listRoles' | 'listPolicies' | 'getSubjectRoles'): IamAdapter.IAdapter {
  const inner = new IamMemoryAdapter({ assignments: { u1: ['reader'], u2: ['reader'] }, roles: [READER] })
  let calls = 0
  return new Proxy(inner, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver)
      if (prop !== method || typeof value !== 'function') return value
      return (...args: unknown[]) => (calls++ === 0 ? new Promise(() => {}) : Reflect.apply(value, inner, args))
    },
  })
}

/** `p`, and whether it has settled yet, so a call that hangs is a value rather than a stuck test. */
function watched<T>(p: Promise<T>): { readonly done: boolean; readonly value: T | undefined } {
  const state = { done: false, value: undefined as T | undefined }
  p.then((value) => {
    state.done = true
    state.value = value
  })
  return state
}

// The engine imports the compiler for its first table. On a fake clock that would seem to take seconds.
beforeAll(async () => {
  await import('../compiled/compiled.compile')
})
beforeEach(() => {
  vi.useFakeTimers()
})
afterEach(() => {
  vi.useRealTimers()
})

describe.each(['listRoles', 'listPolicies', 'getSubjectRoles'] as const)('a load whose %s never settles', (method) => {
  // A subject's load reads twice in a row, its grants and the role list and then its scoped grants, each under
  // adapterTimeoutMs. A check reads its subject before the table.
  const most = method === 'listPolicies' ? T : 2 * T

  it('denies the checks that join it once its time is up, and the next check reads again', async () => {
    const errors: string[] = []
    const engine = new IamEngine({
      adapter: firstCallHangs(method),
      adapterTimeoutMs: T,
      hooks: { onError: (error) => void errors.push(error.message) },
      mode: 'production',
    })
    const started = watched(engine.can('u1', 'read', POST))
    await vi.advanceTimersByTimeAsync(0)
    // Dropped with the request that started the load, as on Workers.
    vi.clearAllTimers()

    await vi.advanceTimersByTimeAsync(10)
    const joined = watched(engine.can('u1', 'read', POST))
    await vi.advanceTimersByTimeAsync(most - 11)
    expect(joined.done).toBe(false)
    await vi.advanceTimersByTimeAsync(1)
    expect({ done: joined.done, value: joined.value }).toEqual({ done: true, value: false })
    expect(errors.some((message) => message.includes('timed out'))).toBe(true)

    // Past what a load takes at most, a check starts it again rather than join it.
    await vi.advanceTimersByTimeAsync(1)
    const fresh = watched(engine.can('u1', 'read', POST))
    await vi.advanceTimersByTimeAsync(T)
    expect({ done: fresh.done, value: fresh.value }).toEqual({ done: true, value: true })
    expect(started.done).toBe(false)
  })

  it('lets healthCheck() report the failure rather than hang', async () => {
    const engine = new IamEngine({ adapter: firstCallHangs(method), adapterTimeoutMs: T, mode: 'production' })
    void engine.can('u1', 'read', POST)
    await vi.advanceTimersByTimeAsync(0)
    vi.clearAllTimers()
    const health = watched(engine.healthCheck())
    await vi.advanceTimersByTimeAsync(T)
    expect(health.done).toBe(true)
    // A subject's load is not part of the probe, so only the lists can fail it.
    expect(health.value?.ok).toBe(method === 'getSubjectRoles')
  })
})

describe('a load joined while it is still on time', () => {
  it('is waited for, and read once', async () => {
    const inner = new IamMemoryAdapter({ assignments: { u1: ['reader'] }, roles: [READER] })
    let reads = 0
    const adapter = new Proxy(inner, {
      get(target, prop, receiver) {
        const value = Reflect.get(target, prop, receiver)
        if (prop !== 'listRoles' || typeof value !== 'function') return value
        return async (...args: unknown[]) => {
          reads++
          await new Promise((resolve) => setTimeout(resolve, T - 5))
          return Reflect.apply(value, inner, args)
        }
      },
    })
    const engine = new IamEngine({ adapter, adapterTimeoutMs: T, mode: 'production' })
    const first = watched(engine.can('u1', 'read', POST))
    await vi.advanceTimersByTimeAsync(T - 10)
    const second = watched(engine.can('u1', 'read', POST))
    await vi.advanceTimersByTimeAsync(10)
    expect([first.value, second.value, reads]).toEqual([true, true, 1])
  })

  it('with adapterTimeoutMs 0, is waited for however long it takes', async () => {
    const inner = new IamMemoryAdapter({ assignments: { u1: ['reader'] }, roles: [READER] })
    const adapter = new Proxy(inner, {
      get(target, prop, receiver) {
        const value = Reflect.get(target, prop, receiver)
        if (prop !== 'listRoles' || typeof value !== 'function') return value
        return async (...args: unknown[]) => {
          await new Promise((resolve) => setTimeout(resolve, 40_000))
          return Reflect.apply(value, inner, args)
        }
      },
    })
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const engine = new IamEngine({ adapter, adapterTimeoutMs: 0, mode: 'production' })
      const first = watched(engine.can('u1', 'read', POST))
      await vi.advanceTimersByTimeAsync(30_000)
      const second = watched(engine.can('u1', 'read', POST))
      await vi.advanceTimersByTimeAsync(10_000)
      expect([first.value, second.value]).toEqual([true, true])
    } finally {
      warn.mockRestore()
    }
  })
})

// A load still running counts against `maxConcurrentSubjectLoads`. One that will never settle counted for good.
describe('subject loads that never settle', () => {
  it('stop counting against maxConcurrentSubjectLoads once they are past their time', async () => {
    const inner = new IamMemoryAdapter({
      assignments: { u1: ['reader'], u2: ['reader'], u3: ['reader'] },
      roles: [READER],
    })
    let hang = true
    const adapter = new Proxy(inner, {
      get(target, prop, receiver) {
        const value = Reflect.get(target, prop, receiver)
        if (prop !== 'getSubjectRoles' || typeof value !== 'function') return value
        return (...args: unknown[]) => (hang ? new Promise(() => {}) : Reflect.apply(value, inner, args))
      },
    })
    const engine = new IamEngine({ adapter, adapterTimeoutMs: T, maxConcurrentSubjectLoads: 2, mode: 'production' })
    void engine.can('u1', 'read', POST)
    void engine.can('u2', 'read', POST)
    await vi.advanceTimersByTimeAsync(0)
    vi.clearAllTimers()
    hang = false
    await vi.advanceTimersByTimeAsync(2 * T + 1)
    const third = watched(engine.can('u3', 'read', POST))
    await vi.advanceTimersByTimeAsync(T)
    expect(third.value).toBe(true)
  })
})

// SECURITY: a store that stops answering leaves every read the engine gave up on pending, as an adapter that does not
// heed the abort signal holds its socket or its place in a queue. Those loads stopped counting once past their time, so
// each window of `adapterTimeoutMs` started `maxConcurrentSubjectLoads` more, and the reads held grew until the process
// ran out of memory. A load whose timeout ran counts until the store answers its reads.
describe('subject loads the engine gave up on', () => {
  it('count against maxConcurrentSubjectLoads until the store answers them', async () => {
    const inner = new IamMemoryAdapter({ assignments: { u0: ['reader'] }, roles: [READER] })
    const held: ((roles: string[]) => void)[] = []
    const adapter = new Proxy(inner, {
      get(target, prop, receiver) {
        const value = Reflect.get(target, prop, receiver)
        if (prop !== 'getSubjectRoles' || typeof value !== 'function') return value
        // A frozen store: the read is held until the test answers it, whatever the signal says.
        return () => new Promise<string[]>((resolve) => held.push(resolve))
      },
    })
    const engine = new IamEngine({ adapter, adapterTimeoutMs: T, maxConcurrentSubjectLoads: 2, mode: 'production' })
    for (let window = 0; window < 5; window++) {
      for (let i = 0; i < 4; i++) void engine.can(`u${window}-${i}`, 'read', POST)
      await vi.advanceTimersByTimeAsync(2 * T + 1)
    }
    expect(held.length).toBe(2)
    // Once the store answers, the loads settle and stop counting.
    for (const answer of held.splice(0)) answer(['reader'])
    await vi.advanceTimersByTimeAsync(0)
    const next = watched(engine.can('u0', 'read', POST))
    await vi.advanceTimersByTimeAsync(0)
    expect(held.length).toBe(1)
    held[0]?.(['reader'])
    await vi.advanceTimersByTimeAsync(T)
    expect(next.value).toBe(true)
  })
})

describe('subject loads an invalidation drops', () => {
  it('still count against maxConcurrentSubjectLoads while the store reads them', async () => {
    const inner = new IamMemoryAdapter({ assignments: { u1: ['reader'], u2: ['reader'] }, roles: [READER] })
    const held: ((roles: string[]) => void)[] = []
    const adapter = new Proxy(inner, {
      get(target, prop, receiver) {
        const value = Reflect.get(target, prop, receiver)
        if (prop !== 'getSubjectRoles' || typeof value !== 'function') return value
        return () => new Promise<string[]>((resolve) => held.push(resolve))
      },
    })
    const engine = new IamEngine({ adapter, adapterTimeoutMs: 0, maxConcurrentSubjectLoads: 1, mode: 'production' })
    const first = watched(engine.can('u1', 'read', POST))
    await vi.advanceTimersByTimeAsync(0)
    engine.cache.invalidate()
    const second = watched(engine.can('u2', 'read', POST))
    await vi.advanceTimersByTimeAsync(0)
    expect({ held: held.length, second: second.value }).toEqual({ held: 1, second: false })
    held[0]?.(['reader'])
    await vi.advanceTimersByTimeAsync(0)
    expect(first.done).toBe(true)
  })
})

// A host that sleeps, a laptop's lid or a paused VM, stops the steady clock on some platforms while the wall clock goes
// on. A load begun before the sleep was joined for twice adapterTimeoutMs of steady time after it, so a check took an
// answer read long before. The join is bounded on both clocks now, each able only to shorten it.
describe('a load joined after the host slept', () => {
  it('is not joined once the wall clock says it began too long ago', async () => {
    const { joinInFlight, runSingleFlight } = await import('../engine.libs')
    let slot: Promise<number> | null = null
    const load = runSingleFlight(
      () => slot,
      (p) => {
        slot = p
      },
      () => new Promise<number>(() => undefined),
      () => undefined,
    )
    // Each join that is taken times out later, unheard.
    const joined = (): boolean => {
      const join = joinInFlight(load, 1_000, 'load')
      join?.catch(() => undefined)
      return join !== null
    }
    expect(joined()).toBe(true)
    const now = Date.now()
    const wall = vi.spyOn(Date, 'now').mockReturnValue(now + 1_001)
    try {
      expect(joined()).toBe(false)
      // A wall clock set back lengthens nothing.
      wall.mockReturnValue(now - 60_000)
      expect(joined()).toBe(true)
    } finally {
      wall.mockRestore()
    }
  })
})
