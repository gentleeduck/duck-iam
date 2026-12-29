import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl, IamAdapter, IamPrimitives } from '../../types'
import { createAdmin, rowCapsOf } from '../engine.libs'
import { IamEngine } from '../index'

const POLICY: AccessControl.IPolicy = {
  algorithm: 'deny-overrides',
  description: '',
  id: 'p1',
  name: 'p1',
  rules: [],
  version: 1,
}
const ROLE: AccessControl.IRole = { description: '', id: 'r1', inherits: [], name: 'r1', permissions: [] }

/** A memory adapter whose named methods never settle, so a caller only returns if something bounds it. */
class Hung extends IamMemoryAdapter {
  readonly hang = new Set<string>()
  readonly signals: (AbortSignal | undefined)[] = []
  private stall<T>(name: string, run: () => Promise<T>): Promise<T> {
    return this.hang.has(name) ? new Promise<T>(() => {}) : run()
  }
  override listPolicies(opts?: IamAdapter.IReadOptions) {
    this.signals.push(opts?.signal)
    return this.stall('listPolicies', () => super.listPolicies(opts))
  }
  override getPolicy(id: string, opts?: IamAdapter.IReadOptions) {
    return this.stall('getPolicy', () => super.getPolicy(id, opts))
  }
  override savePolicy(p: AccessControl.IPolicy) {
    return this.stall('savePolicy', () => super.savePolicy(p))
  }
  override deletePolicy(id: string) {
    return this.stall('deletePolicy', () => super.deletePolicy(id))
  }
  override listRoles(opts?: IamAdapter.IReadOptions) {
    return this.stall('listRoles', () => super.listRoles(opts))
  }
  override getRole(id: string, opts?: IamAdapter.IReadOptions) {
    return this.stall('getRole', () => super.getRole(id, opts))
  }
  override saveRole(r: AccessControl.IRole) {
    return this.stall('saveRole', () => super.saveRole(r))
  }
  override deleteRole(id: string) {
    return this.stall('deleteRole', () => super.deleteRole(id))
  }
  override assignRole(id: string, roleId: string, scope?: string, opts?: IamAdapter.IAssignOptions) {
    return this.stall('assignRole', () => super.assignRole(id, roleId, scope, opts))
  }
  override revokeRole(id: string, roleId: string, scope?: string) {
    return this.stall('revokeRole', () => super.revokeRole(id, roleId, scope))
  }
  override updateAssignmentScope(id: string, roleId: string, from?: string, to?: string) {
    return this.stall('updateAssignmentScope', () => super.updateAssignmentScope(id, roleId, from, to))
  }
  override getSubjectAttributes(id: string, opts?: IamAdapter.IReadOptions) {
    return this.stall('getSubjectAttributes', () => super.getSubjectAttributes(id, opts))
  }
  override setSubjectAttributes(id: string, attrs: IamPrimitives.Attributes) {
    return this.stall('setSubjectAttributes', () => super.setSubjectAttributes(id, attrs))
  }
}

type Admin = IamEngine['admin']

/** Every admin operation, paired with the adapter method it must not outlive. */
const OPS: { name: string; hangs: string; call: (admin: Admin) => Promise<unknown> }[] = [
  { call: (a) => a.listPolicies(), hangs: 'listPolicies', name: 'listPolicies' },
  { call: (a) => a.getPolicy('p1'), hangs: 'getPolicy', name: 'getPolicy' },
  { call: (a) => a.savePolicy(POLICY), hangs: 'savePolicy', name: 'savePolicy' },
  { call: (a) => a.deletePolicy('p1'), hangs: 'deletePolicy', name: 'deletePolicy' },
  { call: (a) => a.listRoles(), hangs: 'listRoles', name: 'listRoles' },
  { call: (a) => a.getRole('r1'), hangs: 'getRole', name: 'getRole' },
  { call: (a) => a.saveRole(ROLE), hangs: 'saveRole', name: 'saveRole' },
  { call: (a) => a.deleteRole('r1'), hangs: 'deleteRole', name: 'deleteRole' },
  { call: (a) => a.assignRole('u1', 'r1'), hangs: 'assignRole', name: 'assignRole' },
  { call: (a) => a.revokeRole('u1', 'r1'), hangs: 'revokeRole', name: 'revokeRole' },
  { call: (a) => a.assignRoles([{ roleId: 'r1', subjectId: 'u1' }]), hangs: 'assignRole', name: 'assignRoles' },
  { call: (a) => a.revokeRoles([{ roleId: 'r1', subjectId: 'u1' }]), hangs: 'revokeRole', name: 'revokeRoles' },
  {
    call: (a) => a.moveRoleScopes([{ roleId: 'r1', subjectId: 'u1', toScope: 's2' }]),
    hangs: 'updateAssignmentScope',
    name: 'moveRoleScopes',
  },
  { call: (a) => a.getAttributes('u1'), hangs: 'getSubjectAttributes', name: 'getAttributes' },
  { call: (a) => a.setAttributes('u1', { tier: 'gold' }), hangs: 'setSubjectAttributes', name: 'setAttributes' },
  { call: (a) => a.export(), hangs: 'listPolicies', name: 'export' },
  {
    call: (a) => a.import({ exportedAt: '', policies: [POLICY], roles: [], schemaVersion: 1 }),
    hangs: 'savePolicy',
    name: 'import',
  },
]

/** Seeded before anything hangs, so a healthy run has the row each operation names. */
async function engineWith(hangs: string[], adapterTimeoutMs = 40): Promise<{ adapter: Hung; engine: IamEngine }> {
  const adapter = new Hung()
  await adapter.savePolicy(POLICY)
  await adapter.saveRole(ROLE)
  await adapter.assignRole('u1', 'r1')
  for (const h of hangs) adapter.hang.add(h)
  return { adapter, engine: new IamEngine({ adapter, adapterTimeoutMs, cacheTTL: 0, mode: 'production' }) }
}

/** Resolves `'HUNG'` if `p` has not settled by `ms`, so a never-settling call is a value rather than a stuck test. */
async function settle(p: Promise<unknown>, ms = 400): Promise<string> {
  const pending = Symbol('pending')
  const raced = await Promise.race([
    p.then(() => 'resolved').catch((e: unknown) => (e instanceof Error ? e.message : String(e))),
    new Promise<symbol>((r) => setTimeout(() => r(pending), ms)),
  ])
  return raced === pending ? 'HUNG' : String(raced)
}

describe('adapterTimeoutMs bounds the admin facade, not only the decision path', () => {
  it.each(OPS)('$name rejects instead of hanging when the adapter never answers', async ({ call, hangs }) => {
    const { engine } = await engineWith([hangs])
    expect(await settle(call(engine.admin))).toMatch(/timed out after 40ms/)
  })

  it.each(OPS)('$name still answers against a healthy adapter', async ({ call }) => {
    const { engine } = await engineWith([])
    expect(await settle(call(engine.admin))).toBe('resolved')
  })

  it('the timeout names the call that expired', async () => {
    const { engine } = await engineWith(['listRoles'])
    await expect(engine.admin.listRoles()).rejects.toThrow('admin.listRoles timed out')
  })

  it('an admin read is given an abort signal, and it fires', async () => {
    const { adapter, engine } = await engineWith(['listPolicies'])
    await expect(engine.admin.listPolicies()).rejects.toThrow(/timed out/)
    const signal = adapter.signals.at(-1)
    expect(signal).toBeInstanceOf(AbortSignal)
    expect(signal?.aborted).toBe(true)
  })

  it('adapterTimeoutMs 0 keeps the documented unbounded behaviour', async () => {
    const { engine } = await engineWith(['listPolicies'], 0)
    expect(await settle(engine.admin.listPolicies(), 150)).toBe('HUNG')
  })

  it('an admin built without withTimeout is unbounded, as the transaction-bound one is', async () => {
    const adapter = new Hung()
    await adapter.savePolicy(POLICY)
    adapter.hang.add('listPolicies')
    const admin = createAdmin(adapter, {
      cache: { invalidatePolicies: () => {}, invalidateRoles: () => {}, invalidateSubject: () => {} },
      rowCaps: rowCapsOf({}),
    })
    expect(await settle(admin.listPolicies(), 150)).toBe('HUNG')
  })

  it('the decision path was already bounded, and still is', async () => {
    const { engine } = await engineWith(['listPolicies'])
    expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
  })

  // SECURITY: an adapter method that throws before it returns a promise left the timeout running, and when it ran out
  // it rejected a promise nobody held. Node ends the process on an unhandled rejection by default.
  it('an adapter call that throws at once leaves no timeout behind, on the decision path and in the admin', async () => {
    vi.useFakeTimers()
    try {
      const adapter = new IamMemoryAdapter()
      adapter.listPolicies = () => {
        throw new Error('db is not connected')
      }
      const engine = new IamEngine({ adapter, adapterTimeoutMs: 40, mode: 'production' })
      expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
      await expect(engine.admin.listPolicies()).rejects.toThrow('db is not connected')
      expect(vi.getTimerCount()).toBe(0)
    } finally {
      vi.useRealTimers()
    }
  })
})

// SECURITY: a method that throws before it returns a promise threw out of the `Promise.all` it was a part of, so the
// calls already started beside it were held by nothing. One that then rejected, or ran out its timeout, was a rejection
// nobody handled, which ends the process by default.
describe('an adapter method that throws at once, beside calls that do not', () => {
  const READER: AccessControl.IRole = {
    description: '',
    id: 'reader',
    inherits: [],
    name: 'reader',
    permissions: [{ action: 'read', resource: 'post' }],
  }
  const POST = { attributes: {}, id: 'p1', type: 'post' }
  const failNow = (): never => {
    throw new Error('store not connected')
  }

  /** The rejections nothing handled while `run` ran, and for `settleMs` after. */
  async function unhandledDuring(run: () => Promise<unknown>, settleMs: number): Promise<string[]> {
    const seen: string[] = []
    const record = (reason: unknown): void => {
      seen.push(String(reason instanceof Error ? reason.message : reason))
    }
    process.on('unhandledRejection', record)
    try {
      await run()
      await new Promise((resolve) => setTimeout(resolve, settleMs))
    } finally {
      process.off('unhandledRejection', record)
    }
    return seen
  }

  it.each(['rejects', 'hangs'] as const)(
    'a read beside one that throws at once leaves nothing behind when it %s',
    async (how) => {
      const adapter = new IamMemoryAdapter({ assignments: { u1: ['reader'] }, roles: [READER] })
      adapter.getSubjectRoles = () =>
        how === 'rejects' ? Promise.reject(new Error('connection refused')) : new Promise<string[]>(() => {})
      adapter.getSubjectAttributes = failNow
      const engine = new IamEngine({ adapter, adapterTimeoutMs: 15, mode: 'production' })
      let verdict: boolean | undefined
      const unhandled = await unhandledDuring(async () => {
        verdict = await engine.can('u1', 'read', POST)
      }, 45)
      expect({ unhandled, verdict }).toEqual({ unhandled: [], verdict: false })
    },
  )

  it('an admin with no timeout, as in a transaction, leaves nothing behind a list beside one that throws', async () => {
    const adapter = new IamMemoryAdapter()
    adapter.listPolicies = () =>
      new Promise((_, reject) => setTimeout(() => reject(new Error('connection refused')), 5))
    adapter.listRoles = failNow
    const admin = createAdmin(adapter, {
      cache: { invalidatePolicies: () => {}, invalidateRoles: () => {}, invalidateSubject: () => {} },
      rowCaps: rowCapsOf({}),
    })
    let thrown: unknown
    const unhandled = await unhandledDuring(async () => {
      thrown = await admin.savePolicy(POLICY).then(
        () => undefined,
        (error: unknown) => error,
      )
    }, 30)
    expect({ rejected: thrown instanceof Error, unhandled }).toEqual({ rejected: true, unhandled: [] })
  })

  // A grant boundary only says how long the subject may be cached. One that cannot be read leaves the subject uncached,
  // so the check answers with the roles the same load read and the next check reads them again. It grants nothing.
  it.each(['throws at once', 'rejects'] as const)(
    'a grant boundary that %s goes on with the roles just read, and caches nothing',
    async (how) => {
      class Bounded extends IamMemoryAdapter {
        getSubjectGrantBoundary(): Promise<number | null> {
          return how === 'rejects' ? Promise.reject(new Error('boundary down')) : failNow()
        }
      }
      const adapter = new Bounded({ assignments: { u1: ['reader'] }, roles: [READER] })
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
      try {
        const engine = new IamEngine({ adapter, adapterTimeoutMs: 15, cacheTTL: 60, mode: 'production' })
        const granted = await engine.can('u1', 'read', POST)
        const ungranted = await engine.can('u2', 'read', POST)
        await adapter.revokeRole('u1', 'reader')
        const revoked = await engine.can('u1', 'read', POST)
        const warned = warn.mock.calls.filter(([m]) => String(m).includes('getSubjectGrantBoundary failed')).length
        expect({ granted, revoked, ungranted, warned }).toEqual({
          granted: true,
          revoked: false,
          ungranted: false,
          warned: 3,
        })
      } finally {
        warn.mockRestore()
      }
    },
  )
})

// The adapter's own write checks were awaited outside adapterTimeoutMs, so one that never answered hung the write.
describe('adapterTimeoutMs bounds the adapter checks an admin write asks before writing', () => {
  const never = (): Promise<never> => new Promise<never>(() => {})
  const MOVE_ROW = { fromScope: 's1', roleId: 'r1', subjectId: 'u1', toScope: 's2' }
  const CHECKS: { name: string; check: string; call: (admin: Admin) => Promise<unknown> }[] = [
    {
      call: (a) => a.import({ exportedAt: '', policies: [POLICY], roles: [], schemaVersion: 1 }),
      check: 'assertWritableId',
      name: 'import',
    },
    {
      call: (a) => a.import({ exportedAt: '', policies: [POLICY], roles: [], schemaVersion: 1 }),
      check: 'assertWritableRow',
      name: 'import',
    },
    {
      call: (a) => a.import({ exportedAt: '', policies: [POLICY], roles: [], schemaVersion: 1 }),
      check: 'idsKeptAsOne',
      name: 'import',
    },
    {
      call: (a) => a.assignRoles([{ roleId: 'r1', subjectId: 'u2' }]),
      check: 'assertWritableGrant',
      name: 'assignRoles',
    },
    { call: (a) => a.moveRoleScopes([MOVE_ROW]), check: 'assertWritableGrant', name: 'moveRoleScopes' },
  ]

  it.each(CHECKS)('$name rejects when $check never answers', async ({ call, check }) => {
    const adapter = new Hung()
    await adapter.savePolicy(POLICY)
    await adapter.saveRole(ROLE)
    await adapter.assignRole('u1', 'r1', 's1')
    // The engine moves a grant itself only for an adapter with no in-place move, which says it keeps no window.
    const asking = Object.assign(adapter, {
      [check]: never,
      storesGrantWindows: false as const,
      updateAssignmentScope: undefined,
    })
    const engine = new IamEngine({ adapter: asking, adapterTimeoutMs: 40, cacheTTL: 0, mode: 'production' })
    expect(await settle(call(engine.admin))).toMatch(new RegExp(`admin\\.${check} timed out after 40ms`))
    expect(await adapter.getSubjectScopedRoles('u1')).toEqual([{ role: 'r1', scope: 's1' }])
  })
})
