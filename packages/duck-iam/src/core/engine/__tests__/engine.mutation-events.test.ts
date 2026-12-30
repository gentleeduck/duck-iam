import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

// Admin writes hard-delete or overwrite, so `onMutation` is often the only record: every write must emit, carry
// the caller's `actor`, and a rolled-back transaction must emit nothing.

/** Collects every event the engine emits, in order. */
function recorder() {
  const events: IamEngineTypes.IMutationEvent[] = []
  return { events, onMutation: (e: IamEngineTypes.IMutationEvent) => void events.push(e) }
}

/** Memory adapter with `withClient`; the copy shares the original's Maps, since only buffered events matter here. */
function bindable(adapter: IamMemoryAdapter): IamMemoryAdapter {
  const copy: IamMemoryAdapter = Object.assign(Object.create(Object.getPrototypeOf(adapter)), adapter)
  return Object.assign(copy, { withClient: () => bindable(adapter) })
}

/** `assignRole` refuses unknown role ids, so the adapters below hold the roles these cases grant. */
const GRANTABLE = [
  { id: 'admin', name: 'Admin', permissions: [] },
  { id: 'editor', name: 'Editor', permissions: [] },
]

describe('engine.admin emits a mutation event per write', () => {
  it('assignRole and revokeRole both emit, carrying subject, role and scope', async () => {
    const { events, onMutation } = recorder()
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: GRANTABLE }), hooks: { onMutation } })

    await engine.admin.assignRole('u1', 'admin', 'org-1')
    await engine.admin.revokeRole('u1', 'admin', 'org-1')

    expect(events.map((e) => e.type)).toEqual(['role.assigned', 'role.revoked'])
    for (const e of events) {
      expect(e).toMatchObject({ roleId: 'admin', scope: 'org-1', subjectId: 'u1' })
      expect(e.at).toBeGreaterThan(0)
    }
  })

  it('carries the actor the caller supplied, on the grant and on the revoke', async () => {
    const { events, onMutation } = recorder()
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: GRANTABLE }), hooks: { onMutation } })

    await engine.admin.assignRole('u1', 'admin', undefined, { actor: 'admin-7' })
    await engine.admin.revokeRole('u1', 'admin', undefined, { actor: 'admin-9' })

    expect(events.map((e) => e.actor)).toEqual(['admin-7', 'admin-9'])
  })

  it('leaves actor absent rather than inventing one when the caller omits it', async () => {
    const { events, onMutation } = recorder()
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: GRANTABLE }), hooks: { onMutation } })

    await engine.admin.assignRole('u1', 'admin')

    expect(events[0]?.actor).toBeUndefined()
  })

  it('bulk writes emit one event per row, each carrying that row own actor', async () => {
    const { events, onMutation } = recorder()
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: GRANTABLE }), hooks: { onMutation } })

    await engine.admin.assignRoles([
      { opts: { actor: 'admin-1' }, roleId: 'admin', subjectId: 'u1' },
      { opts: { actor: 'admin-2' }, roleId: 'editor', subjectId: 'u2' },
    ])

    expect(events).toHaveLength(2)
    expect(events.map((e) => e.actor)).toEqual(['admin-1', 'admin-2'])
    expect(events.every((e) => e.type === 'role.assigned')).toBe(true)
  })

  it('revokeRoles emits one role.revoked per row', async () => {
    const { events, onMutation } = recorder()
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: GRANTABLE }), hooks: { onMutation } })

    await engine.admin.assignRoles([
      { roleId: 'admin', subjectId: 'u1' },
      { roleId: 'admin', subjectId: 'u2' },
    ])
    events.length = 0
    await engine.admin.revokeRoles([
      { opts: { actor: 'admin-3' }, roleId: 'admin', subjectId: 'u1' },
      { opts: { actor: 'admin-3' }, roleId: 'admin', subjectId: 'u2' },
    ])

    expect(events.map((e) => e.type)).toEqual(['role.revoked', 'role.revoked'])
    expect(events.every((e) => e.actor === 'admin-3')).toBe(true)
  })

  it('policy and role definition writes emit their own types', async () => {
    const { events, onMutation } = recorder()
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: GRANTABLE }), hooks: { onMutation } })

    await engine.admin.saveRole({ id: 'reader', name: 'Reader', permissions: [] }, { actor: 'admin-1' })
    await engine.admin.savePolicy({ algorithm: 'first-match', id: 'p1', name: 'P', rules: [] }, { actor: 'admin-1' })
    await engine.admin.deletePolicy('p1', { actor: 'admin-1' })
    await engine.admin.deleteRole('reader', { actor: 'admin-1' })

    expect(events.map((e) => e.type)).toEqual(['role.saved', 'policy.saved', 'policy.deleted', 'role.deleted'])
    expect(events.every((e) => e.actor === 'admin-1')).toBe(true)
  })

  it.each(['merge', 'replace'] as const)(
    'a %s import reports every row it wrote, and what it deleted',
    async (mode) => {
      const { events, onMutation } = recorder()
      const policy = (id: string) => ({ algorithm: 'first-match' as const, id, name: id, rules: [] })
      const adapter = new IamMemoryAdapter({ policies: [policy('old'), policy('kept')], roles: GRANTABLE })
      const engine = new IamEngine({ adapter, hooks: { onMutation } })

      const result = await engine.admin.import(
        {
          exportedAt: new Date(0).toISOString(),
          policies: [policy('kept'), policy('new')],
          roles: [{ id: 'editor', name: 'Editor', permissions: [] }],
          schemaVersion: 1,
        },
        { mode },
        { actor: 'admin-1' },
      )

      const name = (e: IamEngineTypes.IMutationEvent): string =>
        'policyId' in e ? e.policyId : 'roleId' in e ? e.roleId : ''
      // In the order of the writes: `old` holds no deny, so it goes first, and a role is deleted after the saves.
      const saved = ['policy.saved kept', 'policy.saved new', 'role.saved editor']
      expect(events.map((e) => `${e.type} ${name(e)}`)).toEqual(
        mode === 'replace' ? ['policy.deleted old', ...saved, 'role.deleted admin'] : saved,
      )
      expect(events.every((e) => e.actor === 'admin-1')).toBe(true)
      expect(result).toEqual({
        policiesAdded: 2,
        policiesDeleted: mode === 'replace' ? 1 : 0,
        rolesAdded: 1,
        rolesDeleted: mode === 'replace' ? 1 : 0,
      })
    },
  )

  // Half a history would read as a finished import.
  it('an import that fails part way reports nothing', async () => {
    const { events, onMutation } = recorder()
    const adapter = new IamMemoryAdapter({ roles: GRANTABLE })
    vi.spyOn(adapter, 'saveRole').mockRejectedValue(new Error('store down'))
    const engine = new IamEngine({ adapter, hooks: { onMutation } })
    const snapshot = {
      exportedAt: new Date(0).toISOString(),
      policies: [{ algorithm: 'first-match' as const, id: 'p1', name: 'P', rules: [] }],
      roles: GRANTABLE,
      schemaVersion: 1 as const,
    }
    await expect(engine.admin.import(snapshot)).rejects.toThrow('store down')
    expect(events).toEqual([])
  })

  it('attributes.set carries the key names and never the values', async () => {
    const { events, onMutation } = recorder()
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: GRANTABLE }), hooks: { onMutation } })

    await engine.admin.setAttributes('u1', { email: 'someone@example.com', tier: 'gold' }, { actor: 'admin-1' })

    const event = events[0]
    expect(event?.type).toBe('attributes.set')
    expect(event).toMatchObject({ keys: ['email', 'tier'], subjectId: 'u1' })
    // The bag often holds personal data and the event likely lands in a durable log.
    expect(JSON.stringify(event)).not.toContain('someone@example.com')
  })

  it('a hook that throws does not fail the write it is reporting on', async () => {
    const consoleErr = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({ roles: GRANTABLE }),
        hooks: {
          onMutation: () => {
            throw new Error('history-store-down')
          },
        },
      })

      await expect(engine.admin.assignRole('u1', 'admin')).resolves.not.toThrow()
      expect(await engine.getEffectiveRoles('u1')).toContain('admin')
      expect(consoleErr.mock.calls.map(([text]) => text)).toEqual([
        '[@gentleduck/iam:engine] onMutation hook threw - swallowed to preserve decision',
      ])
    } finally {
      consoleErr.mockRestore()
    }
  })

  it('emits nothing at all when no onMutation hook is wired', async () => {
    // The sink is only built when the hook exists, so an unhooked engine pays nothing.
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: GRANTABLE }) })
    await expect(engine.admin.assignRole('u1', 'admin')).resolves.not.toThrow()
  })
})

describe('mutation events under a transaction', () => {
  it('buffers until flush, so a committed write reports once', async () => {
    const { events, onMutation } = recorder()
    const engine = new IamEngine({
      adapter: bindable(new IamMemoryAdapter({ roles: GRANTABLE })),
      hooks: { onMutation },
    })

    const perms = engine.withTransaction({})
    await perms.admin.assignRole('u1', 'admin', undefined, { actor: 'admin-1' })
    expect(events).toEqual([])

    await perms.pending.flush()
    expect(events.map((e) => e.type)).toEqual(['role.assigned'])
  })

  it('discard drops them, so a rolled-back grant leaves no history', async () => {
    const { events, onMutation } = recorder()
    const engine = new IamEngine({
      adapter: bindable(new IamMemoryAdapter({ roles: GRANTABLE })),
      hooks: { onMutation },
    })

    const perms = engine.withTransaction({})
    await perms.admin.assignRole('u1', 'admin')
    perms.pending.discard()
    await perms.pending.flush()

    expect(events).toEqual([])
  })

  it('a write through engine.admin buffers too, so a rollback leaves no history', async () => {
    const { events, onMutation } = recorder()
    const engine = new IamEngine({
      adapter: bindable(new IamMemoryAdapter({ roles: GRANTABLE })),
      hooks: { onMutation },
    })

    const perms = engine.withTransaction({})
    await perms.engine.admin.assignRole('u1', 'admin')
    expect(events).toEqual([])

    perms.pending.discard()
    await perms.pending.flush()
    expect(events).toEqual([])
  })

  it('does not de-duplicate: two writes of the same grant are two history entries', async () => {
    // Invalidations collapse, but each write is a distinct event.
    const { events, onMutation } = recorder()
    const engine = new IamEngine({
      adapter: bindable(new IamMemoryAdapter({ roles: GRANTABLE })),
      hooks: { onMutation },
    })

    const perms = engine.withTransaction({})
    await perms.admin.assignRole('u1', 'admin')
    await perms.admin.assignRole('u1', 'admin')
    await perms.pending.flush()

    expect(events).toHaveLength(2)
  })
})

// Every event of an import carried the time the import started, not the time its write completed.
describe('engine.admin.import stamps each event when its write completes', () => {
  it('gives each event the time after its own write', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    try {
      vi.setSystemTime(1_000_000)
      const adapter = new IamMemoryAdapter({ policies: [], roles: [] })
      const save = adapter.savePolicy.bind(adapter)
      adapter.savePolicy = async (p: Parameters<typeof save>[0]) => {
        await save(p)
        vi.setSystemTime(Date.now() + 1000)
      }
      const { events, onMutation } = recorder()
      const engine = new IamEngine({ adapter, hooks: { onMutation } })
      const policy = (id: string) => ({ algorithm: 'deny-overrides' as const, id, name: id, rules: [] })

      await engine.admin.import({ exportedAt: '', policies: [policy('a'), policy('b')], roles: [], schemaVersion: 1 })

      expect(events.map((e) => e.at)).toEqual([1_001_000, 1_002_000])
    } finally {
      vi.useRealTimers()
    }
  })
})

// The admin object is built once, and left the emitter out when no hook was set then, so a hook added after the first
// read of `admin` never heard a direct write. A transaction read the hook once, and called it bare, so a hook that is a
// method of a class lost its `this`.
describe('onMutation is read when an event is sent, as a method of the hooks object', () => {
  /** Hooks as a class, whose method reads `this`; the field is private, as a key the engine does not call is refused. */
  class History {
    readonly #events: string[]
    constructor(events: string[]) {
      this.#events = events
    }
    onMutation(event: IamEngineTypes.IMutationEvent): void {
      this.#events.push(event.type)
    }
  }

  it('hears a direct write when the hook is added after admin was first read', async () => {
    const hooks: IamEngineTypes.IHooks = {}
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: GRANTABLE }), hooks })
    await engine.admin.assignRole('u1', 'admin')
    const events: string[] = []
    hooks.onMutation = (event) => void events.push(event.type)

    await engine.admin.revokeRole('u1', 'admin')
    expect(events).toEqual(['role.revoked'])
  })

  it('calls a hook that is a method of a class with its this, in a transaction too', async () => {
    const events: string[] = []
    const engine = new IamEngine({
      adapter: bindable(new IamMemoryAdapter({ roles: GRANTABLE })),
      hooks: new History(events),
    })
    await engine.admin.assignRole('u1', 'admin')
    const tx = engine.withTransaction({})
    await tx.admin.revokeRole('u1', 'admin')
    await tx.pending.flush()
    expect(events).toEqual(['role.assigned', 'role.revoked'])
  })

  it('hears the writes of a transaction when the hook is added before the commit', async () => {
    const hooks: IamEngineTypes.IHooks = {}
    const engine = new IamEngine({ adapter: bindable(new IamMemoryAdapter({ roles: GRANTABLE })), hooks })
    const tx = engine.withTransaction({})
    await tx.admin.assignRole('u1', 'admin')
    const events: string[] = []
    hooks.onMutation = (event) => void events.push(event.type)

    await tx.pending.flush()
    expect(events).toEqual(['role.assigned'])
  })
})

// SECURITY: a revoke that removed nothing sent role.revoked with no changed field, so an audit log recorded a revocation
// while the subject kept the access. Where the adapter has revokeRoleMany, a single revoke goes through it and the event
// says whether a grant was removed.
describe('revokeRole says whether it removed a grant, where the adapter can tell', () => {
  /** A memory adapter with a revokeRoleMany that reports the rows that held a grant, as Drizzle's does. */
  function reporting() {
    const adapter = new IamMemoryAdapter({ roles: GRANTABLE })
    const revokeRoleMany = vi.fn(async (rows: readonly { subjectId: string; roleId: string; scope?: string }[]) => {
      const removed: number[] = []
      for (const [i, r] of rows.entries()) {
        const held = await adapter.getSubjectScopedRoles(r.subjectId)
        const had =
          r.scope === undefined
            ? (await adapter.getSubjectRoles(r.subjectId)).includes(r.roleId) || held.some((h) => h.role === r.roleId)
            : held.some((h) => h.role === r.roleId && h.scope === r.scope)
        await adapter.revokeRole(r.subjectId, r.roleId, r.scope)
        if (had) removed.push(i)
      }
      return removed
    })
    return { adapter: Object.assign(adapter, { revokeRoleMany }), revokeRoleMany }
  }

  it('reports changed: false for a revoke that removed nothing, and true for one that did', async () => {
    const { events, onMutation } = recorder()
    const { adapter, revokeRoleMany } = reporting()
    const engine = new IamEngine({ adapter, hooks: { onMutation } })
    await engine.admin.assignRole('u1', 'admin', 'org-1')

    await engine.admin.revokeRole('u1', 'admin', 'org-2')
    await engine.admin.revokeRole('u1', 'admin', 'org-1', { actor: 'ops' })

    expect(revokeRoleMany).toHaveBeenCalledTimes(2)
    expect(events.slice(1)).toMatchObject([
      { changed: false, scope: 'org-2', type: 'role.revoked' },
      { actor: 'ops', changed: true, scope: 'org-1', type: 'role.revoked' },
    ])
    expect(await adapter.getSubjectScopedRoles('u1')).toEqual([])
  })

  it('CONTROL: sends no changed field where the adapter has no revokeRoleMany', async () => {
    const { events, onMutation } = recorder()
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: GRANTABLE }), hooks: { onMutation } })
    await engine.admin.revokeRole('u1', 'admin', 'org-2')
    expect(events[0]).not.toHaveProperty('changed')
  })
})
