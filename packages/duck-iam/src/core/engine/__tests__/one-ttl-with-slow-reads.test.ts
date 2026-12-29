import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'

// The table, the policies merged for the interpreter and a subject's roles are all built from cached lists, and each
// expires with the first of the lists it was built from. A list can lapse while another is still being read. What was
// built from it used to count as fresh then, and an old answer lasted for two `cacheTTL`s.

const TTL = 1_000
const STEP = 10
/** The longest a read takes. An answer may be late by the read before the change and the one that waits for it. */
const SLOWEST = 40
const CHANGE_AT = 450

const ALLOW: AccessControl.IRole = { id: 'editor', name: 'E', permissions: [{ action: 'edit', resource: 'doc' }] }
const BARE: AccessControl.IRole = { id: 'editor', name: 'E', permissions: [] }
const STAFF: AccessControl.IRole = { id: 'staff', inherits: ['editor'], name: 'S', permissions: [] }
const LOCK: AccessControl.IPolicy = {
  algorithm: 'deny-overrides',
  id: 'lock',
  name: 'L',
  rules: [{ actions: ['edit'], conditions: { all: [] }, effect: 'deny', id: 'r', priority: 1, resources: ['doc'] }],
}

type Rows = { policies: AccessControl.IPolicy[]; roles: AccessControl.IRole[] }
type Delays = { policies: number; roles: number; subject: number }

/** What another process does to the store, unseen by this engine: it takes the permission away from `u1`. */
const CHANGES: Record<string, Rows> = {
  'a policy now denies it': { policies: [LOCK], roles: [ALLOW, STAFF] },
  'the role is no longer inherited': { policies: [], roles: [ALLOW, { ...STAFF, inherits: [] }] },
  'the role lost it': { policies: [], roles: [BARE, STAFF] },
}

const BEFORE: Rows = { policies: [], roles: [ALLOW, STAFF] }

class SlowAdapter extends IamMemoryAdapter {
  stored = BEFORE
  private _delays: Delays

  constructor(delays: Delays) {
    super({ ...BEFORE, assignments: { u1: ['staff'] } })
    this._delays = delays
  }

  // What is read is what was stored when the read began, as with a query.
  private async _after<T>(ms: number, value: T): Promise<T> {
    await new Promise((resolve) => setTimeout(resolve, ms))
    return value
  }
  override listPolicies() {
    return this._after(this._delays.policies, this.stored.policies)
  }
  override listRoles() {
    return this._after(this._delays.roles, this.stored.roles)
  }
  override async getSubjectRoles(subjectId: string) {
    return this._after(this._delays.subject, await super.getSubjectRoles(subjectId))
  }
}

const ASK = {
  can: (engine: IamEngine) => engine.can('u1', 'edit', { attributes: {}, type: 'doc' }),
  permissions: async (engine: IamEngine) => {
    return Object.values(await engine.permissions('u1', [{ action: 'edit', resource: 'doc' }])).every(Boolean)
  },
}

// The engine imports the compiler for its first table. On a fake clock that would seem to take seconds.
beforeAll(async () => {
  await import('../compiled/compiled.compile')
})
beforeEach(() => {
  vi.useFakeTimers()
  vi.setSystemTime(Date.UTC(2026, 0, 15))
})
afterEach(() => {
  vi.useRealTimers()
})

describe.each([
  ['production', { mode: 'production' }],
  ['development', { mode: 'development' }],
  ['first-applicable', { mode: 'development', policyCombine: 'first-applicable' }],
] as const)('an old answer lasts one cacheTTL, not two: %s', (name, config) => {
  const cases = Object.keys(CHANGES)
    // The roles' policy comes first, so under 'first-applicable' no other policy is asked.
    .filter((change) => name !== 'first-applicable' || change !== 'a policy now denies it')
    .flatMap((change) =>
      (['can', 'permissions'] as const).flatMap((ask) => [false, true].map((preload) => ({ ask, change, preload }))),
    )

  it.each(cases)('$change: $ask(), preload: $preload', async ({ ask, change, preload }) => {
    const late: string[] = []
    const errors: string[] = []
    for (const delays of [
      { policies: 0, roles: SLOWEST, subject: 0 },
      { policies: SLOWEST, roles: 0, subject: 0 },
      { policies: 5, roles: 15, subject: SLOWEST },
      { policies: SLOWEST, roles: 25, subject: 10 },
    ]) {
      const adapter = new SlowAdapter(delays)
      const onError = (error: Error) => void errors.push(`${JSON.stringify(delays)}: ${error.message}`)
      const engine = new IamEngine({ ...config, adapter, cacheTTL: TTL / 1000, hooks: { onError } }) as IamEngine
      if (preload) {
        const ready = engine.preload()
        await vi.advanceTimersByTimeAsync(3 * SLOWEST)
        await ready
      }

      let allowed = 0
      let lastAllowed = 0
      const asked: Promise<void>[] = []
      for (let at = 0; at < CHANGE_AT + 3 * TTL; at += STEP) {
        if (at === CHANGE_AT) adapter.stored = CHANGES[change] as Rows
        asked.push(
          ASK[ask](engine).then((ok) => {
            if (!ok) return
            allowed++
            lastAllowed = Math.max(lastAllowed, at)
          }),
        )
        await vi.advanceTimersByTimeAsync(STEP)
      }
      await vi.advanceTimersByTimeAsync(3 * SLOWEST)
      await Promise.all(asked)

      expect(allowed).toBeGreaterThanOrEqual(CHANGE_AT / STEP)
      const lasted = lastAllowed - CHANGE_AT
      if (lasted > TTL + 2 * SLOWEST) late.push(`${JSON.stringify(delays)}: ${lasted}ms`)
    }
    expect(late).toEqual([])
    // Development answers twice, from the same rows, so it may never call this a disagreement.
    expect(errors).toEqual([])
  })
})

// A frozen instance, or a store that answers late, kept an old answer one `cacheTTL` from when the answer came, not from
// when it was read: the bound was stretched by up to `adapterTimeoutMs`. Each entry now lapses one `cacheTTL` after its
// load began.
class TimedAdapter extends SlowAdapter {
  /** When the first read of each list began. */
  readonly began: { policies?: number; roles?: number } = {}
  override listPolicies() {
    this.began.policies ??= Date.now()
    return super.listPolicies()
  }
  override listRoles() {
    this.began.roles ??= Date.now()
    return super.listRoles()
  }
}

/** The list each change is made in. */
const CHANGED_IN: Record<string, 'policies' | 'roles'> = {
  'a policy now denies it': 'policies',
  'the role is no longer inherited': 'roles',
  'the role lost it': 'roles',
}

describe.each(['production', 'development'] as const)('an answer that comes late: %s', (mode) => {
  it.each(Object.keys(CHANGES))('lapses one cacheTTL after the read began: %s', async (change) => {
    const late = TTL / 4
    const adapter = new TimedAdapter({ policies: late, roles: late, subject: late })
    const engine = new IamEngine({ adapter, adapterTimeoutMs: 2 * late, cacheTTL: TTL / 1000, mode }) as IamEngine
    const first = ASK.can(engine)
    // The subject and the role list, then the policies.
    await vi.advanceTimersByTimeAsync(2 * late)
    expect(await first).toBe(true)
    adapter.stored = CHANGES[change] as Rows
    expect(await ASK.can(engine)).toBe(true)
    const began = adapter.began[CHANGED_IN[change] ?? 'roles'] ?? Number.NaN
    await vi.advanceTimersByTimeAsync(began + TTL - Date.now())
    const after = ASK.can(engine)
    await vi.advanceTimersByTimeAsync(4 * late)
    expect(await after).toBe(false)
  })
})

// A host that sleeps, a laptop's lid or a paused VM, stops the steady clock on some platforms (Bun on macOS, Node on
// Linux) while the wall clock goes on. A role list read before the sleep and answered after it was kept a full cacheTTL
// from the wake, so a change made during the sleep was not seen for that long. It is now kept no longer than one
// cacheTTL after its read began on the wall clock too. The policies are read once the roles are in, after the sleep.
describe.each(['production', 'development'] as const)('an answer that comes after the host slept: %s', (mode) => {
  const inRoles = Object.keys(CHANGES).filter((change) => CHANGED_IN[change] === 'roles')

  it.each(inRoles)('is not kept past one cacheTTL from its read on the wall clock: %s', async (change) => {
    const late = TTL / 4
    const adapter = new TimedAdapter({ policies: late, roles: late, subject: late })
    const engine = new IamEngine({ adapter, cacheTTL: TTL / 1000, mode }) as IamEngine
    const first = ASK.can(engine)
    await vi.advanceTimersByTimeAsync(late / 2)
    // The sleep: the wall clock moves on, the steady clock and the timers do not. The change is made meanwhile.
    vi.setSystemTime(Date.now() + TTL)
    adapter.stored = CHANGES[change] as Rows
    await vi.advanceTimersByTimeAsync(2 * late)
    await first
    const after = ASK.can(engine)
    await vi.advanceTimersByTimeAsync(4 * late)
    expect(await after).toBe(false)
  })
})
