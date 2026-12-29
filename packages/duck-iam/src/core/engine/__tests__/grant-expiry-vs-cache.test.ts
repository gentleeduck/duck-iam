import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl, IamAdapter } from '../../types'
import { IamEngine } from '../engine'

// Pins that a time-boxed grant's bounds win over the subject cache (`cacheTTL`, 60s by default).
// The adapter below applies `[startsAt, expiresAt)` exactly as drizzle does, so what fails here fails there.

/** A time-boxed grant, as the drizzle assignment row stores one. */
interface IWindowedGrant {
  readonly role: string
  readonly scope?: string
  readonly startsAt?: number
  readonly expiresAt?: number
}

/** The drizzle adapter's temporal half only: every read applies `[startsAt, expiresAt)` at `Date.now()`. */
class WindowedAdapter implements IamAdapter.IAdapter {
  reads = 0
  private _grants: IWindowedGrant[]
  private _roles: AccessControl.IRole[]

  constructor(roles: AccessControl.IRole[], grants: IWindowedGrant[]) {
    this._roles = roles
    this._grants = grants
  }

  private _active(): IWindowedGrant[] {
    const now = Date.now()
    return this._grants.filter(
      (g) => (g.startsAt === undefined || now >= g.startsAt) && (g.expiresAt === undefined || now < g.expiresAt),
    )
  }

  async listPolicies(): Promise<AccessControl.IPolicy[]> {
    return []
  }
  async getPolicy(): Promise<AccessControl.IPolicy | null> {
    return null
  }
  async savePolicy(): Promise<void> {}
  async deletePolicy(): Promise<void> {}
  async listRoles(): Promise<AccessControl.IRole[]> {
    return this._roles
  }
  async getRole(id: string): Promise<AccessControl.IRole | null> {
    return this._roles.find((r) => r.id === id) ?? null
  }
  async saveRole(): Promise<void> {}
  async deleteRole(): Promise<void> {}
  async getSubjectRoles(): Promise<string[]> {
    this.reads += 1
    return [
      ...new Set(
        this._active()
          .filter((g) => g.scope === undefined)
          .map((g) => g.role),
      ),
    ]
  }
  /** The earliest future bound, which the engine caps its cache entry at; same rule as the drizzle adapter. */
  async getSubjectGrantBoundary(): Promise<number | null> {
    const now = Date.now()
    const future: number[] = []
    for (const g of this._grants) {
      if (g.startsAt !== undefined && g.startsAt > now) future.push(g.startsAt)
      if (g.expiresAt !== undefined && g.expiresAt > now) future.push(g.expiresAt)
    }
    return future.length === 0 ? null : Math.min(...future)
  }

  async getSubjectScopedRoles(): Promise<{ role: string; scope: string }[]> {
    const out: { role: string; scope: string }[] = []
    for (const g of this._active()) if (g.scope !== undefined) out.push({ role: g.role, scope: g.scope })
    return out
  }
  async assignRole(): Promise<void> {}
  async revokeRole(): Promise<void> {}
  async getSubjectAttributes(): Promise<Record<string, never>> {
    return {}
  }
  async setSubjectAttributes(): Promise<void> {}
}

const ROLES: AccessControl.IRole[] = [
  { id: 'break-glass', name: 'Break glass', permissions: [{ action: 'delete', resource: 'database' }] },
  { id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'database' }] },
]

const DB = { attributes: {}, type: 'database' } as const

const T0 = Date.UTC(2026, 0, 15, 12, 0, 0)

beforeEach(() => {
  vi.useFakeTimers()
  vi.setSystemTime(T0)
})
afterEach(() => {
  vi.useRealTimers()
})

describe('a grant that expires stops granting, whatever the cache thinks', () => {
  it('denies the millisecond the window closes, not one cacheTTL later', async () => {
    // A 30-second break-glass grant under the default 60-second cache TTL.
    const adapter = new WindowedAdapter(ROLES, [{ expiresAt: T0 + 30_000, role: 'break-glass' }])
    const engine = new IamEngine({ adapter })

    expect(await engine.can('u1', 'delete', DB)).toBe(true)

    vi.setSystemTime(T0 + 30_000)
    expect(await engine.can('u1', 'delete', DB)).toBe(false)
  })

  it('the cached snapshot does not outlive the grant by a single millisecond', async () => {
    const adapter = new WindowedAdapter(ROLES, [{ expiresAt: T0 + 1_000, role: 'break-glass' }])
    const engine = new IamEngine({ adapter })

    expect(await engine.can('u1', 'delete', DB)).toBe(true)
    vi.setSystemTime(T0 + 999)
    expect(await engine.can('u1', 'delete', DB)).toBe(true)
    vi.setSystemTime(T0 + 1_000)
    expect(await engine.can('u1', 'delete', DB)).toBe(false)
  })

  it('a grant that has not started yet does not stay denied past its start', async () => {
    // The mirror case, which costs availability rather than safety.
    const adapter = new WindowedAdapter(ROLES, [{ role: 'break-glass', startsAt: T0 + 10_000 }])
    const engine = new IamEngine({ adapter })

    expect(await engine.can('u1', 'delete', DB)).toBe(false)
    vi.setSystemTime(T0 + 10_000)
    expect(await engine.can('u1', 'delete', DB)).toBe(true)
  })

  it('an unbounded grant is still cached for the full TTL', async () => {
    // The cap comes from the grants, not from a blanket shortening.
    const adapter = new WindowedAdapter(ROLES, [{ role: 'reader' }])
    const engine = new IamEngine({ adapter })

    await engine.can('u1', 'read', DB)
    const afterFirst = adapter.reads
    vi.setSystemTime(T0 + 59_000)
    await engine.can('u1', 'read', DB)

    expect(adapter.reads).toBe(afterFirst)
  })

  it('the earliest boundary wins when a subject holds several windows', async () => {
    const adapter = new WindowedAdapter(ROLES, [
      { expiresAt: T0 + 45_000, role: 'reader' },
      { expiresAt: T0 + 5_000, role: 'break-glass' },
    ])
    const engine = new IamEngine({ adapter })

    expect(await engine.can('u1', 'delete', DB)).toBe(true)
    vi.setSystemTime(T0 + 5_000)
    expect(await engine.can('u1', 'delete', DB)).toBe(false)
    expect(await engine.can('u1', 'read', DB)).toBe(true)
    vi.setSystemTime(T0 + 45_000)
    expect(await engine.can('u1', 'read', DB)).toBe(false)
  })
})

// `getSubjectGrantBoundary` is advisory: every bad answer must mean "cache less", never "grant longer"
// or an undecidable subject.
describe('a store that reports its boundary badly', () => {
  class HintedAdapter extends WindowedAdapter {
    constructor(
      grants: IWindowedGrant[],
      private readonly _hint: () => Promise<number | null>,
    ) {
      super(ROLES, grants)
    }
    override async getSubjectGrantBoundary(): Promise<number | null> {
      return await this._hint()
    }
  }

  // `NaN` and `-Infinity` name no moment, so they are read as a failed answer; see the end of this file.
  it.each([['Infinity', Number.POSITIVE_INFINITY]])(
    '%s is ignored rather than shortening or extending the entry',
    async (_label, hint) => {
      const adapter = new HintedAdapter([{ role: 'reader' }], async () => hint)
      const engine = new IamEngine({ adapter })

      expect(await engine.can('u1', 'read', DB)).toBe(true)
      const afterFirst = adapter.reads
      vi.setSystemTime(T0 + 59_000)
      expect(await engine.can('u1', 'read', DB)).toBe(true)
      expect(adapter.reads, 'a nonsense hint must not change the entry lifetime').toBe(afterFirst)
      vi.setSystemTime(T0 + 61_000)
      expect(await engine.can('u1', 'read', DB)).toBe(true)
      expect(adapter.reads, 'and the TTL must still expire the entry').toBeGreaterThan(afterFirst)
    },
  )

  // `0` is not nonsense: it is the epoch, a bound long past.
  it.each([
    ['one millisecond ago', T0 - 1],
    ['the epoch', 0],
  ])('a boundary already in the past (%s) leaves nothing cached, so the next call re-reads', async (_l, hint) => {
    const adapter = new HintedAdapter([{ role: 'reader' }], async () => hint)
    const engine = new IamEngine({ adapter })

    expect(await engine.can('u1', 'read', DB)).toBe(true)
    const afterFirst = adapter.reads
    expect(await engine.can('u1', 'read', DB)).toBe(true)
    expect(adapter.reads, 'an already-passed bound must not be cached as a live entry').toBeGreaterThan(afterFirst)
  })

  it('a boundary past the TTL does not extend the entry beyond it', async () => {
    const adapter = new HintedAdapter([{ role: 'reader' }], async () => T0 + 3_600_000)
    const engine = new IamEngine({ adapter })

    expect(await engine.can('u1', 'read', DB)).toBe(true)
    const afterFirst = adapter.reads
    vi.setSystemTime(T0 + 61_000)
    expect(await engine.can('u1', 'read', DB)).toBe(true)
    expect(adapter.reads).toBeGreaterThan(afterFirst)
  })

  it('a throwing boundary costs caching, not the decision', async () => {
    // The read still enforces the bounds; a broken advisory method only disables caching for this subject.
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const adapter = new HintedAdapter([{ expiresAt: T0 + 30_000, role: 'break-glass' }], async () => {
        throw new Error('boundary query blew up')
      })
      const engine = new IamEngine({ adapter })

      expect(await engine.can('u1', 'delete', DB)).toBe(true)
      const afterFirst = adapter.reads
      expect(await engine.can('u1', 'delete', DB)).toBe(true)
      expect(adapter.reads, 'an unknown boundary means no cache entry, not a longer one').toBeGreaterThan(afterFirst)

      // and the window is still the window
      vi.setSystemTime(T0 + 30_000)
      expect(await engine.can('u1', 'delete', DB)).toBe(false)
      expect(warn).toHaveBeenCalled()
    } finally {
      warn.mockRestore()
    }
  })

  it('says which subject and which method degraded, and nothing else about them', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const adapter = new HintedAdapter([{ role: 'reader' }], async () => {
        throw new Error('boundary query blew up')
      })
      await new IamEngine({ adapter }).can('u1', 'read', DB)
      const message = warn.mock.calls.map((c) => c.join(' ')).join('\n')
      expect(message).toContain('getSubjectGrantBoundary')
      expect(message).toContain('boundary query blew up')
    } finally {
      warn.mockRestore()
    }
  })
})

// A boundary that names no moment, as NaN, an ISO string or -Infinity, was read as none, so the subject was cached for
// the full `cacheTTL`, and an ended grant kept granting. It is read as a failed answer now: warned of, and not cached.
describe('a grant boundary that names no moment', () => {
  const build = (answer: unknown) => {
    const adapter = new IamMemoryAdapter({
      assignments: { 'u\n1': ['viewer'], u1: ['viewer'] },
      roles: [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }],
    })
    const reads = vi.spyOn(adapter, 'getSubjectRoles')
    Object.assign(adapter, { getSubjectGrantBoundary: async () => answer })
    return { engine: new IamEngine<string, string, string, string>({ adapter, cacheTTL: 60 }), reads }
  }
  const post = { attributes: {}, type: 'post' }

  it.each([
    ['NaN', Number.NaN],
    ['an ISO string', '2026-12-31T00:00:00Z'],
    ['-Infinity', Number.NEGATIVE_INFINITY],
    ['undefined', undefined],
    ['an object', {}],
  ])('%s is warned of, and the subject is not cached', async (_name, answer) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const { engine, reads } = build(answer)
      expect(await engine.can('u1', 'read', post)).toBe(true)
      expect(await engine.can('u1', 'read', post)).toBe(true)
      expect(reads).toHaveBeenCalledTimes(2)
      expect(warn.mock.calls.some((call) => String(call[0]).includes('getSubjectGrantBoundary'))).toBe(true)
    } finally {
      warn.mockRestore()
    }
  })

  it.each([
    ['Infinity', Number.POSITIVE_INFINITY],
    ['a Date ahead', new Date(Date.now() + 3_600_000)],
    ['null', null],
  ])('%s still caches the subject', async (_name, answer) => {
    const { engine, reads } = build(answer)
    await engine.can('u1', 'read', post)
    await engine.can('u1', 'read', post)
    expect(reads).toHaveBeenCalledTimes(1)
  })

  // The id is quoted, as the engine's other warnings quote one, so a line break in it cannot forge a log line.
  it('quotes the subject id in the warning', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const { engine } = build(Number.NaN)
      await engine.can('u\n1', 'read', post)
      const line = warn.mock.calls
        .map((call) => String(call[0]))
        .find((text) => text.includes('getSubjectGrantBoundary'))
      expect(line).toContain('"u\\n1"')
      expect(line).not.toContain('\n')
    } finally {
      warn.mockRestore()
    }
  })
})

// SECURITY: a check that came in after a grant ended joined the load begun before, and took its answer: the grant, for
// as long as the load took, up to twice adapterTimeoutMs. A joiner that came in at or after the moment the load says
// a grant changes now loads again.
describe('a check that joins a load begun before a grant changed', () => {
  /** A windowed adapter whose scoped read, the last of a load, waits for `release`. */
  class HeldAdapter extends WindowedAdapter {
    private _gate: Promise<void> | undefined
    release: () => void = () => undefined
    hold(): void {
      this._gate = new Promise((resolve) => {
        this.release = resolve
      })
    }
    override async getSubjectScopedRoles(): Promise<{ role: string; scope: string }[]> {
      const gate = this._gate
      this._gate = undefined
      if (gate !== undefined) await gate
      return super.getSubjectScopedRoles()
    }
  }

  it.each([
    ['a grant that ends', [{ expiresAt: T0 + 1_000, role: 'break-glass' }], [true, false]],
    ['a grant that starts', [{ role: 'break-glass', startsAt: T0 + 1_000 }], [false, true]],
  ] as const)('%s: the joiner reads the store again', async (_what, grants, [before, after]) => {
    const adapter = new HeldAdapter(ROLES, [...grants])
    const engine = new IamEngine({ adapter, cacheTTL: 60_000 })
    adapter.hold()
    const first = engine.can('u1', 'delete', DB)
    await vi.advanceTimersByTimeAsync(0)
    vi.setSystemTime(T0 + 1_000)
    const second = engine.can('u1', 'delete', DB)
    await vi.advanceTimersByTimeAsync(0)
    adapter.release()
    expect([await first, await second]).toEqual([before, after])
  })

  // A store names a boundary that has just passed, up to a second old, as Drizzle does. A load that began after it read
  // the grants as they are now, so a joiner takes its answer.
  it('a load that began after the boundary it names is current, for a joiner too', async () => {
    class LateBoundary extends HeldAdapter {
      override async getSubjectGrantBoundary(): Promise<number | null> {
        return T0 + 1_000
      }
    }
    const adapter = new LateBoundary(ROLES, [{ role: 'break-glass', startsAt: T0 + 1_000 }])
    const engine = new IamEngine({ adapter, cacheTTL: 60_000 })
    vi.setSystemTime(T0 + 1_500)
    adapter.hold()
    const first = engine.can('u1', 'delete', DB)
    await vi.advanceTimersByTimeAsync(0)
    vi.setSystemTime(T0 + 1_600)
    const second = engine.can('u1', 'delete', DB)
    await vi.advanceTimersByTimeAsync(0)
    adapter.release()
    expect([await first, await second, adapter.reads]).toEqual([true, true, 1])
  })

  describe('a boundary the store could not answer', () => {
    class NoBoundary extends HeldAdapter {
      override async getSubjectGrantBoundary(): Promise<number | null> {
        throw new Error('down')
      }
    }
    beforeEach(() => {
      vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    })
    afterEach(() => {
      vi.restoreAllMocks()
    })

    it('makes a joiner that came in after the load began read the store again', async () => {
      const adapter = new NoBoundary(ROLES, [{ expiresAt: T0 + 1_000, role: 'break-glass' }])
      const engine = new IamEngine({ adapter, cacheTTL: 60_000 })
      adapter.hold()
      const first = engine.can('u1', 'delete', DB)
      await vi.advanceTimersByTimeAsync(0)
      vi.setSystemTime(T0 + 1_000)
      const second = engine.can('u1', 'delete', DB)
      await vi.advanceTimersByTimeAsync(0)
      adapter.release()
      expect([await first, await second]).toEqual([true, false])
    })

    it('does not deny a joiner the load it began again', async () => {
      const adapter = new NoBoundary(ROLES, [{ role: 'break-glass' }])
      const engine = new IamEngine({ adapter, cacheTTL: 60_000 })
      adapter.hold()
      const first = engine.can('u1', 'delete', DB)
      await vi.advanceTimersByTimeAsync(0)
      vi.setSystemTime(T0 + 10)
      const second = engine.can('u1', 'delete', DB)
      await vi.advanceTimersByTimeAsync(0)
      adapter.release()
      expect([await first, await second, adapter.reads]).toEqual([true, true, 2])
    })
  })

  it('CONTROL: a joiner that came in before the change takes the answer, and the store is read once', async () => {
    const adapter = new HeldAdapter(ROLES, [{ expiresAt: T0 + 1_000, role: 'break-glass' }])
    const engine = new IamEngine({ adapter, cacheTTL: 60_000 })
    adapter.hold()
    const first = engine.can('u1', 'delete', DB)
    await vi.advanceTimersByTimeAsync(0)
    vi.setSystemTime(T0 + 999)
    const second = engine.can('u1', 'delete', DB)
    await vi.advanceTimersByTimeAsync(0)
    adapter.release()
    expect([await first, await second, adapter.reads]).toEqual([true, true, 1])
  })
})
