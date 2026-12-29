import { beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { hasIamErrorCode } from '../../errors'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

/**
 * Memory adapter with `withClient`; the copy shares the original's Maps, like a transaction over the same rows.
 * Only cache behaviour is tested here; real isolation is covered against Postgres.
 */
function bindable(adapter: IamMemoryAdapter): IamMemoryAdapter {
  const copy: IamMemoryAdapter = Object.assign(Object.create(Object.getPrototypeOf(adapter)), adapter)
  return Object.assign(copy, { withClient: () => bindable(adapter) })
}

/** `assignRole` refuses unknown role ids, so the adapters below hold the role these cases grant. */
const GRANTABLE = [{ id: 'admin', name: 'Admin', permissions: [] }]

/** What the engine told its peers. */
let published: IamEngineTypes.IInvalidateEvent[] = []
const recording = (adapter: IamMemoryAdapter): IamEngine =>
  new IamEngine({
    adapter: bindable(adapter),
    invalidator: { publish: (event) => void published.push(event), subscribe: () => () => {} },
  })

describe('IamEngine.withTransaction', () => {
  let engine: IamEngine

  beforeEach(() => {
    published = []
    engine = recording(new IamMemoryAdapter({ roles: GRANTABLE }))
  })

  it('throws when the adapter cannot join a transaction', () => {
    const plain = new IamEngine({ adapter: new IamMemoryAdapter({ roles: GRANTABLE }) })

    try {
      plain.withTransaction({})
      throw new Error('expected withTransaction() to throw')
    } catch (err) {
      expect(hasIamErrorCode(err, 'IAM_ENGINE_ADAPTER_NOT_TRANSACTIONAL')).toBe(true)
    }
  })

  it('a bound read sees a role assigned on the same bound facade', async () => {
    const perms = engine.withTransaction({})
    await perms.admin.assignRole('u1', 'admin')

    expect(await perms.getEffectiveRoles('u1')).toContain('admin')
  })

  it('buffers invalidation instead of applying it to the shared cache', async () => {
    expect(await engine.getEffectiveRoles('u1')).toEqual([])
    const perms = engine.withTransaction({})
    await perms.admin.assignRole('u1', 'admin')

    expect(await engine.getEffectiveRoles('u1')).toEqual([])
    expect(published).toEqual([])
    expect(perms.pending.size).toBe(1)

    await perms.pending.flush()
    expect(await engine.getEffectiveRoles('u1')).toContain('admin')
    expect(published).toEqual([{ kind: 'roles' }])
  })

  it('discard drops buffered invalidation and tells no peer', async () => {
    const perms = engine.withTransaction({})
    await perms.admin.assignRole('u1', 'admin')
    perms.pending.discard()
    await perms.pending.flush()

    expect(perms.pending.size).toBe(0)
    expect(published).toEqual([])
  })

  it('the bound facade reads through its own caches, never polluting the shared ones', async () => {
    // Warm the shared cache with "u1 has no roles".
    expect(await engine.getEffectiveRoles('u1')).toEqual([])

    const perms = engine.withTransaction({})
    await perms.admin.assignRole('u1', 'admin')

    // The bound view sees the uncommitted grant; the shared engine's warm cache still says no.
    expect(await perms.getEffectiveRoles('u1')).toContain('admin')
    expect(await engine.getEffectiveRoles('u1')).toEqual([])
  })

  it('the unbound engine.admin still invalidates immediately', async () => {
    expect(await engine.getEffectiveRoles('u1')).toEqual([])
    await engine.admin.assignRole('u1', 'admin')

    expect(await engine.getEffectiveRoles('u1')).toContain('admin')
  })

  it('the bound admin validates its input exactly as the unbound one does', async () => {
    const perms = engine.withTransaction({})

    await expect(perms.admin.assignRole('', 'admin')).rejects.toThrow()
  })

  it('policy writes buffer their invalidation too', async () => {
    const perms = engine.withTransaction({})
    await perms.admin.savePolicy({
      algorithm: 'deny-overrides',
      id: 'p1',
      name: 'p',
      rules: [],
    })

    expect(published).toEqual([])
    expect(perms.pending.size).toBe(1)

    await perms.pending.flush()
    expect(published).toEqual([{ kind: 'policies' }])
  })

  it('two bound facades over the same engine keep separate buffers', async () => {
    const a = engine.withTransaction({})
    const b = engine.withTransaction({})
    await a.admin.assignRole('u1', 'admin')

    expect(a.pending.size).toBe(1)
    expect(b.pending.size).toBe(0)
  })
})

describe('the bound facade answers from inside the transaction', () => {
  const READ_POST = { action: 'read', resource: 'post' }
  const post = { attributes: {}, type: 'post' }

  it('every read sees a write the shared engine does not see yet', async () => {
    const engine = new IamEngine({
      adapter: bindable(new IamMemoryAdapter({ assignments: { u1: ['admin'] }, roles: GRANTABLE })),
      mode: 'development',
    })
    expect(await engine.can('u1', 'read', post)).toBe(false)

    const perms = engine.withTransaction({})
    await perms.admin.saveRole({ id: 'admin', name: 'Admin', permissions: [READ_POST] })

    const subject = { attributes: {}, id: 'u1', roles: ['admin'] }
    expect(await perms.can('u1', 'read', post)).toBe(true)
    expect((await perms.check('u1', 'read', post)).allowed).toBe(true)
    expect((await perms.authorize({ action: 'read', resource: post, subject })).allowed).toBe(true)
    expect((await perms.explain('u1', 'read', post)).decision.allowed).toBe(true)
    expect(await perms.permissions('u1', [READ_POST])).toEqual({ 'read:post': true })

    // The shared caches still hold the old role, and only a flush drops them.
    expect(await engine.can('u1', 'read', post)).toBe(false)
    await perms.pending.flush()
    expect(await engine.can('u1', 'read', post)).toBe(true)
  })
})

describe('the bound facade exposes one write surface', () => {
  let engine: IamEngine

  beforeEach(() => {
    published = []
    engine = recording(new IamMemoryAdapter({ roles: GRANTABLE }))
  })

  it('engine.admin is the buffered admin', () => {
    const perms = engine.withTransaction({})

    expect(perms.engine.admin).toBe(perms.admin)
  })

  it('a write through engine.admin buffers instead of touching the shared cache', async () => {
    const perms = engine.withTransaction({})
    await perms.engine.admin.assignRole('u1', 'admin')

    expect(published).toEqual([])
    expect(perms.pending.size).toBe(1)

    await perms.pending.flush()
    expect(published).toEqual([{ kind: 'roles' }])
  })

  it('a revoke through engine.admin stops answering on the shared engine once flushed', async () => {
    await engine.admin.assignRole('u1', 'admin')
    expect(await engine.getEffectiveRoles('u1')).toContain('admin')

    const perms = engine.withTransaction({})
    await perms.engine.admin.revokeRole('u1', 'admin')
    await perms.pending.flush()

    expect(await engine.getEffectiveRoles('u1')).toEqual([])
  })
})

// A nested transaction buffered its events in its own pending, which the docs do not say to flush, so a committed
// revoke left no audit event.
// A nested transaction is a savepoint: its `pending.flush()` says it was released, its `discard()` that it was rolled
// back. Its events went to the outer buffer as they were made, so a savepoint rolled back with no `discard()` still had
// them sent by the outer flush, events for grants and revokes that never happened.
describe('a nested withTransaction, as to its mutation events', () => {
  function nested() {
    const events: string[] = []
    const engine = new IamEngine({
      adapter: bindable(new IamMemoryAdapter({ roles: GRANTABLE })),
      hooks: { onMutation: (event) => void events.push(event.type) },
    })
    const outer = engine.withTransaction({})
    const inner = outer.engine.withTransaction({})
    return { events, inner, outer }
  }

  it('sends each event once when the nested and the outer transaction both commit', async () => {
    const { events, inner, outer } = nested()
    await outer.admin.assignRole('u1', 'admin')
    await inner.admin.revokeRole('u1', 'admin')
    await inner.pending.flush()
    expect(events).toEqual([])
    await outer.pending.flush()
    expect(events).toEqual(['role.assigned', 'role.revoked'])
  })

  it('sends none of the nested writes when the nested one rolls back inside an outer commit', async () => {
    const { events, inner, outer } = nested()
    await outer.admin.assignRole('u1', 'admin')
    await inner.admin.revokeRole('u1', 'admin')
    inner.pending.discard()
    await outer.pending.flush()
    expect(events).toEqual(['role.assigned'])
  })

  it('sends none of the nested writes when the nested one is never released, with no discard either', async () => {
    const { events, inner, outer } = nested()
    await outer.admin.assignRole('u1', 'admin')
    await inner.admin.revokeRole('u1', 'admin')
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      await outer.pending.flush()
      expect(logged).toHaveBeenCalledTimes(1)
    } finally {
      logged.mockRestore()
    }
    expect(events).toEqual(['role.assigned'])
  })

  it('sends nothing when the nested one commits inside an outer rollback', async () => {
    const { events, inner, outer } = nested()
    await outer.admin.assignRole('u1', 'admin')
    await inner.admin.revokeRole('u1', 'admin')
    await inner.pending.flush()
    outer.pending.discard()
    expect(events).toEqual([])
  })

  it('takes back what a released savepoint handed up when it is discarded after all', async () => {
    const { events, inner, outer } = nested()
    await inner.admin.assignRole('u1', 'admin')
    await inner.pending.flush()
    inner.pending.discard()
    await outer.pending.flush()
    expect(events).toEqual([])
  })

  it('carries events up through two savepoints, and takes them back from the top when the innermost is discarded', async () => {
    const { events, inner, outer } = nested()
    const innermost = inner.engine.withTransaction({})
    await innermost.admin.assignRole('u1', 'admin')
    await innermost.pending.flush()
    await inner.pending.flush()
    expect(events).toEqual([])
    innermost.pending.discard()
    await outer.pending.flush()
    expect(events).toEqual([])
  })
})

// Only the outermost transaction's flush, after the real commit, may clear the shared caches, tell the peers or send
// events; a nested one only hands its work to the one it is in. A nested flush cleared the shared caches and published
// before the outer commit, so a peer could load the old rows again in between, and a nested discard after its flush
// left the outer view holding what the savepoint wrote.
describe('a nested withTransaction, as to the shared caches and the outer view', () => {
  beforeEach(() => {
    published = []
  })

  it('tells the peers nothing at a nested flush, and everything at the outer one', async () => {
    const store = new IamMemoryAdapter({ roles: GRANTABLE })
    const outer = recording(store).withTransaction({})
    const inner = outer.engine.withTransaction({})
    await inner.admin.assignRole('u1', 'admin')

    await inner.pending.flush()
    expect(published).toEqual([])

    await outer.pending.flush()
    expect(published.length).toBeGreaterThan(0)
  })

  it('clears the outer view when a savepoint is discarded after its flush', async () => {
    const store = new IamMemoryAdapter({ roles: GRANTABLE })
    const outer = recording(store).withTransaction({})
    const inner = outer.engine.withTransaction({})
    await inner.admin.assignRole('u1', 'admin')
    await inner.pending.flush()
    expect(await outer.getEffectiveRoles('u1')).toEqual(['admin'])

    // The store rolls back to the savepoint.
    await IamMemoryAdapter.prototype.revokeRole.call(store, 'u1', 'admin')
    inner.pending.discard()

    expect(await outer.getEffectiveRoles('u1')).toEqual([])
    expect(await inner.getEffectiveRoles('u1')).toEqual([])
  })

  it('says so loudly when the outer flush finds a nested pending neither flushed nor discarded', async () => {
    const events: string[] = []
    const engine = new IamEngine({
      adapter: bindable(new IamMemoryAdapter({ roles: GRANTABLE })),
      hooks: { onMutation: (event) => void events.push(event.type) },
    })
    const outer = engine.withTransaction({})
    const inner = outer.engine.withTransaction({})
    const innermost = inner.engine.withTransaction({})
    await inner.admin.assignRole('u1', 'admin')
    await innermost.admin.revokeRole('u1', 'admin')
    await inner.pending.flush()
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      await outer.pending.flush()
      expect(logged).toHaveBeenCalledTimes(1)
      expect(String(logged.mock.calls[0]?.[0])).toMatch(/1 mutation event.*neither flushed nor discarded/)
    } finally {
      logged.mockRestore()
    }
    expect(events).toEqual(['role.assigned'])
  })
})

// The bound `explain` read `this`, so taken off its object, as `const { explain } = tx`, it threw a TypeError.
describe('a transaction-bound engine, its methods taken off it', () => {
  it('explains when explain is taken off the bound engine', async () => {
    const engine = new IamEngine({
      adapter: bindable(new IamMemoryAdapter({ roles: GRANTABLE })),
      mode: 'development',
    })
    // Typed with its receiver; taken off its object from JavaScript, or past a cast, it has none.
    const explain = engine.withTransaction({}).explain as unknown as (
      subjectId: string,
      action: string,
      resource: { attributes: Record<string, never>; type: string },
    ) => ReturnType<IamEngine['explain']>
    const trace = await explain('u1', 'read', { attributes: {}, type: 'post' })
    expect(trace.decision.allowed).toBe(false)
  })
})
