import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

type Action = 'read' | 'delete'
type Res = 'post'
type Role = 'viewer'

const viewer: AccessControl.IRole<Action, Res, Role> = {
  id: 'viewer',
  name: 'Viewer',
  permissions: [{ action: 'read', resource: 'post' }],
}
const post = { attributes: {}, type: 'post' as const }
const never = () => new Promise<never>(() => undefined)

function adapter() {
  return new IamMemoryAdapter<Action, Res, Role>({ assignments: { u1: ['viewer'] }, roles: [viewer] })
}

/** A memory adapter that answers `withClient`, so the bound facade can bind it. */
function bindable(a: IamMemoryAdapter<Action, Res, Role>): IamMemoryAdapter<Action, Res, Role> {
  const copy = Object.assign(Object.create(Object.getPrototypeOf(a)), a)
  return Object.assign(copy, { withClient: () => bindable(a) })
}

function engineWith(
  hooks: IamEngineTypes.IHooks<Action, Res>,
  opts: { adapter?: IamMemoryAdapter<Action, Res, Role>; hookTimeoutMs?: number } = {},
) {
  return new IamEngine<Action, Res, Role>({
    adapter: opts.adapter ?? adapter(),
    hooks,
    hookTimeoutMs: opts.hookTimeoutMs ?? 20,
    mode: 'production',
  })
}

async function within<T>(p: Promise<T>, ms: number): Promise<T | 'pending'> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const cutoff = new Promise<'pending'>((resolve) => {
    timer = setTimeout(() => resolve('pending'), ms)
  })
  try {
    return await Promise.race([p, cutoff])
  } finally {
    clearTimeout(timer)
  }
}

let logged: string[] = []
beforeEach(() => {
  logged = []
  vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => {
    logged.push(String(args[0]))
  })
})
afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('a hook whose promise never settles does not hold the call open', () => {
  it('onDeny', async () => {
    expect(await within(engineWith({ onDeny: never }).can('u1', 'delete', post), 1_000)).toBe(false)
    expect(logged.some((l) => l.includes('onDeny hook did not settle within 20ms'))).toBe(true)
  })

  it('afterEvaluate', async () => {
    expect(await within(engineWith({ afterEvaluate: never }).can('u1', 'read', post), 1_000)).toBe(true)
  })

  it('onError, with the adapter down', async () => {
    const down = adapter()
    vi.spyOn(down, 'listPolicies').mockRejectedValue(new Error('adapter down'))
    expect(await within(engineWith({ onError: never }, { adapter: down }).can('u1', 'read', post), 1_000)).toBe(false)
  })

  it('beforeEvaluate fails closed through onError', async () => {
    const errors: string[] = []
    const engine = engineWith({ beforeEvaluate: never, onError: (err) => void errors.push(err.message) })
    expect(await within(engine.can('u1', 'read', post), 1_000)).toBe(false)
    expect(errors).toEqual([expect.stringContaining('beforeEvaluate hook did not settle within 20ms')])
  })

  it('beforeEvaluate in explain() rejects', async () => {
    const engine = new IamEngine<Action, Res, Role, string, 'development'>({
      adapter: adapter(),
      hooks: { beforeEvaluate: never },
      hookTimeoutMs: 20,
      mode: 'development',
    })
    await expect(within(engine.explain('u1', 'read', post), 1_000)).rejects.toThrow(
      /beforeEvaluate hook did not settle/,
    )
  })

  it('onDeny in permissions()', async () => {
    const checks = [
      { action: 'delete', resource: 'post' },
      { action: 'read', resource: 'post' },
    ] as const
    expect(await within(engineWith({ onDeny: never }).permissions('u1', checks), 1_000)).toEqual({
      'delete:post': false,
      'read:post': true,
    })
  })

  it('onMutation, and the write still lands', async () => {
    const engine = engineWith({ onMutation: never })
    expect(await within(engine.admin.assignRole('u2', 'viewer'), 1_000)).toBeUndefined()
    expect(await engine.can('u2', 'read', post)).toBe(true)
  })

  it('onMutation draining on a transaction flush, and the invalidation still applies', async () => {
    const engine = engineWith({ onMutation: never }, { adapter: bindable(adapter()) })
    expect(await engine.can('u2', 'read', post)).toBe(false)
    const perms = engine.withTransaction({})
    await perms.admin.assignRole('u2', 'viewer')

    expect(await within(perms.pending.flush(), 1_000)).toBeUndefined()
    expect(await engine.can('u2', 'read', post)).toBe(true)
  })

  it('a rejection arriving after the window is still logged', async () => {
    const late = () => new Promise<void>((_, reject) => setTimeout(() => reject(new Error('late')), 40))
    expect(await engineWith({ onDeny: late }, { hookTimeoutMs: 10 }).can('u1', 'delete', post)).toBe(false)
    await new Promise((resolve) => setTimeout(resolve, 80))
    expect(logged.some((l) => l.includes('onDeny hook threw'))).toBe(true)
  })
})

describe('hookTimeoutMs', () => {
  it('CONTROL: a hook that settles inside the window is still awaited', async () => {
    const audited: string[] = []
    const onDeny = async () => {
      await new Promise((resolve) => setTimeout(resolve, 5))
      audited.push('denied')
    }
    await engineWith({ onDeny }, { hookTimeoutMs: 1_000 }).can('u1', 'delete', post)
    expect(audited).toEqual(['denied'])
    expect(logged).toEqual([])
  })

  it('CONTROL: 0 waits indefinitely', async () => {
    expect(await within(engineWith({ onDeny: never }, { hookTimeoutMs: 0 }).can('u1', 'delete', post), 60)).toBe(
      'pending',
    )
  })

  it('does not start a timer for a hook that returns synchronously', async () => {
    const spy = vi.spyOn(globalThis, 'setTimeout')
    const timed = () => spy.mock.calls.filter((c) => c[1] === 4_321).length
    await engineWith({ onDeny: () => undefined }, { hookTimeoutMs: 4_321 }).can('u1', 'delete', post)
    expect(timed()).toBe(0)
    await engineWith({ onDeny: async () => undefined }, { hookTimeoutMs: 4_321 }).can('u1', 'delete', post)
    expect(timed()).toBe(1)
  })

  // A timer that is still set keeps the process alive for as long as it runs.
  it('leaves no timer behind once the hooks have answered', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    const timers: number[] = []
    const engine = engineWith({
      beforeEvaluate: async (req) => {
        timers.push(vi.getTimerCount())
        return req
      },
      onDeny: async () => void timers.push(vi.getTimerCount()),
    })
    await engine.can('u1', 'delete', post)
    expect(timers).toEqual([0, 0])
    expect(vi.getTimerCount()).toBe(0)
  })

  it('defaults to 5 seconds', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    let called = false
    let done = false
    const engine = new IamEngine<Action, Res, Role>({
      adapter: adapter(),
      adapterTimeoutMs: 0,
      hooks: {
        onDeny: () => {
          called = true
          return never()
        },
      },
    })
    void engine.can('u1', 'delete', post).then(() => {
      done = true
    })
    for (let i = 0; i < 1_000 && !called; i++) await Promise.resolve()
    expect(called).toBe(true)
    await vi.advanceTimersByTimeAsync(4_999)
    expect(done).toBe(false)
    await vi.advanceTimersByTimeAsync(1)
    for (let i = 0; i < 100 && !done; i++) await Promise.resolve()
    expect(done).toBe(true)
  })

  it.each([Number.NaN, -1, Number.POSITIVE_INFINITY])('rejects %s', (hookTimeoutMs) => {
    expect(() => new IamEngine<Action, Res, Role>({ adapter: adapter(), hookTimeoutMs })).toThrow(
      'IAM_ENGINE_INVALID_CONFIG',
    )
  })
})

// `await` reads a value's `then` again, after the engine read it once to tell a promise from a value. A result whose
// `then` appears only on that second read was adopted as a thenable that never settles, past `hookTimeoutMs`.
describe('a hook result is read once, so its then cannot appear after the timeout is armed', () => {
  const lateThen = <T extends object>(value: T): T => {
    let reads = 0
    return Object.defineProperty(value, 'then', {
      get: () => (++reads === 1 ? undefined : (_ok: unknown, _no: unknown) => undefined),
    })
  }
  const withinASecond = <T>(p: Promise<T>): Promise<T | 'hung'> =>
    Promise.race([p, new Promise<'hung'>((resolve) => setTimeout(() => resolve('hung'), 1_000))])

  it('beforeEvaluate', async () => {
    const engine = engineWith({ beforeEvaluate: (req) => lateThen({ ...req }) })
    expect(await withinASecond(engine.can('u1', 'read', post))).toBe(true)
  })

  it('a then that appears only on the first read is a promise for the timeout', async () => {
    let reads = 0
    const result = Object.defineProperty({}, 'then', {
      get: () => (++reads === 1 ? () => undefined : undefined),
    })
    const engine = engineWith({ beforeEvaluate: () => result as never })
    expect(await withinASecond(engine.can('u1', 'read', post))).toBe(false)
  })
})

// `Promise.resolve` reads the `constructor` of a promise, outside the hook wrapper's `try`, so a throwing getter there
// rejected the check the hook belonged to.
describe('a hook promise whose constructor cannot be read', () => {
  it.each(['afterEvaluate', 'onDeny', 'onMetrics'] as const)('%s is swallowed like any hook throw', async (name) => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const odd = () =>
        Object.defineProperty(Promise.resolve(), 'constructor', {
          get: () => {
            throw new Error('no constructor')
          },
        })
      const engine = engineWith({ [name]: odd } as IamEngineTypes.IHooks<Action, Res>)
      expect(await engine.can('u1', 'delete', post)).toBe(false)
      expect(await engine.can('u1', 'read', post)).toBe(true)
    } finally {
      error.mockRestore()
    }
  })
})

// The same for an adapter: the race took an answer whose `then` was not there yet as a value, and the `await` after it
// adopted the `then` that appeared, which never settled, so the timeout could no longer reject.
describe('an adapter answer is read once, so its then cannot appear after the timeout', () => {
  it.each([50, 0])('adapterTimeoutMs %i', async (adapterTimeoutMs) => {
    const a = adapter()
    let reads = 0
    const answer = Object.defineProperty(['viewer'], 'then', {
      get: () => (++reads === 1 ? undefined : (_ok: unknown, _no: unknown) => undefined),
    })
    vi.spyOn(a, 'getSubjectRoles').mockImplementation(() => answer as never)
    const engine = new IamEngine<Action, Res, Role>({ adapter: a, adapterTimeoutMs, mode: 'production' })
    const settled = await Promise.race([
      engine.can('u1', 'read', post),
      new Promise<'hung'>((resolve) => setTimeout(() => resolve('hung'), 1_000)),
    ])
    expect(settled).toBe(false)
  })
})

// SECURITY: hookTimeoutMs bounded each hook call, so a batch with a stalled sink waited it once per check and hook, and
// one request of 1,024 checks held its caller for hours. A batch now waits on its hooks for hookTimeoutMs in all, from
// the first hook it runs, and calls each hook after that without waiting for it.
describe('a permissions() batch whose hooks stall', () => {
  const checks = Array.from({ length: 50 }, (_, i) => ({
    action: i % 2 === 0 ? ('delete' as const) : ('read' as const),
    resource: 'post' as const,
    resourceId: `p${i}`,
  }))

  it.each([
    ['afterEvaluate and onDeny', { afterEvaluate: never, onDeny: never }],
    ['onError, with the adapter down', { onError: never, afterEvaluate: never }],
  ] as const)('waits hookTimeoutMs in all: %s', async (what, hooks) => {
    const calls: string[] = []
    const counted = Object.fromEntries(
      Object.entries(hooks).map(([name, hook]) => [
        name,
        () => {
          calls.push(name)
          return hook()
        },
      ]),
    )
    const a = adapter()
    if (what.startsWith('onError')) vi.spyOn(a, 'getSubjectRoles').mockRejectedValue(new Error('down'))
    const engine = engineWith(counted, { adapter: a, hookTimeoutMs: 20 })
    const started = Date.now()
    const answer = await within(engine.permissions('u1', checks), 1_000)
    expect(answer).not.toBe('pending')
    expect(Object.values(answer as Record<string, boolean>).filter(Boolean).length).toBe(
      what.startsWith('onError') ? 0 : 25,
    )
    expect(Date.now() - started).toBeLessThan(500)
    // Every hook was still called, once per check it is for.
    expect(calls.length).toBeGreaterThanOrEqual(50)
  })
})
