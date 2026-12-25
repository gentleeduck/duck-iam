import { afterEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

// What a transaction-bound engine leaves on the shared engine it came from: after a commit, after a rollback, through
// a nested transaction, through what `peek()` hands out, and when the broadcast fails.

const POST = { attributes: {}, id: 'p1', type: 'post' }
const EDITOR: AccessControl.IRole = { id: 'editor', name: 'E', permissions: [{ action: 'edit', resource: 'post' }] }

/**
 * Memory adapter with `withClient`; the copy shares the original's Maps. That is a transaction whose rows every read
 * sees at once, as on one SQLite connection, where the shared engine reads on the transaction's connection too.
 */
function bindable(adapter: IamMemoryAdapter): IamMemoryAdapter {
  const copy: IamMemoryAdapter = Object.assign(Object.create(Object.getPrototypeOf(adapter)), adapter)
  return Object.assign(copy, { withClient: () => bindable(adapter) })
}

type Failure = false | 'reject' | 'throw'

function setup(assignments: Record<string, string[]> = {}) {
  const store = new IamMemoryAdapter({ assignments, roles: [EDITOR] })
  const published: IamEngineTypes.IInvalidateEvent[] = []
  let failure: Failure = false
  const engine = new IamEngine({
    adapter: bindable(store),
    cacheTTL: 600,
    invalidator: {
      publish: (event) => {
        if (failure === 'throw') throw new Error('bus down')
        if (failure === 'reject') return Promise.reject(new Error('bus down'))
        published.push(event)
      },
      subscribe: () => () => {},
    },
    mode: 'production',
  })
  const can = (on: { can: IamEngine['can'] } = engine) => on.can('alice', 'edit', POST)
  return { can, engine, failWith: (f: Failure) => void (failure = f), published, store }
}

afterEach(() => {
  vi.restoreAllMocks()
})

describe('a rollback, when the shared engine read on the transaction connection', () => {
  it('ends the allow the shared engine cached from the rolled-back grant, and tells no peer', async () => {
    const { can, engine, published, store } = setup()
    const perms = engine.withTransaction({})
    await perms.admin.assignRole('alice', 'editor')
    expect(await can()).toBe(true)

    await store.revokeRole('alice', 'editor') // what the rollback undoes
    perms.pending.discard()

    expect(await can()).toBe(false)
    expect(published).toEqual([])
  })
})

describe('a nested transaction, perms.engine.withTransaction()', () => {
  it('reaches the shared engine and its peers once both flush', async () => {
    const { can, engine, published } = setup({ alice: ['editor'] })
    expect(await can()).toBe(true)
    const perms = engine.withTransaction({})
    const inner = perms.engine.withTransaction({})
    await inner.admin.revokeRole('alice', 'editor')
    await inner.pending.flush()
    await perms.pending.flush()

    expect(await can()).toBe(false)
    expect(published).toContainEqual({ kind: 'roles' })
  })

  it('reaches the shared engine when only the outer one flushes', async () => {
    const { can, engine } = setup({ alice: ['editor'] })
    expect(await can()).toBe(true)
    const perms = engine.withTransaction({})
    await perms.engine.withTransaction({}).admin.revokeRole('alice', 'editor')
    await perms.pending.flush()

    expect(await can()).toBe(false)
  })

  it('shows its write to the outer view at once', async () => {
    const { can, engine } = setup({ alice: ['editor'] })
    const perms = engine.withTransaction({})
    expect(await can(perms)).toBe(true)
    await perms.engine.withTransaction({}).admin.revokeRole('alice', 'editor')

    expect(await can(perms)).toBe(false)
  })

  it('ends on its rollback what the outer view and the shared engine read of its write', async () => {
    const { can, engine, store } = setup()
    const perms = engine.withTransaction({})
    const inner = perms.engine.withTransaction({})
    await inner.admin.assignRole('alice', 'editor')
    expect([await can(perms), await can()]).toEqual([true, true])

    await store.revokeRole('alice', 'editor') // what the savepoint's rollback undoes
    inner.pending.discard()

    expect([await can(perms), await can()]).toEqual([false, false])
  })
})

describe('what pending.peek() and peekMutations() hand out', () => {
  it('an entry edited through peek() leaves the flush clearing what the write needs', async () => {
    const { can, engine } = setup({ alice: ['editor'] })
    expect(await can()).toBe(true)
    const perms = engine.withTransaction({})
    await perms.admin.revokeRole('alice', 'editor')
    const [entry] = perms.pending.peek()
    Object.assign(entry as object, { kind: 'policies' })
    await perms.pending.flush()

    expect(await can()).toBe(false)
  })

  it('an event edited through peekMutations() reaches onMutation as the write made it', async () => {
    const seen: IamEngineTypes.IMutationEvent[] = []
    const store = new IamMemoryAdapter({ assignments: { alice: ['editor'] }, roles: [EDITOR] })
    const engine = new IamEngine({
      adapter: bindable(store),
      hooks: { onMutation: (event) => void seen.push(event) },
      mode: 'production',
    })
    const perms = engine.withTransaction({})
    await perms.admin.revokeRole('alice', 'editor')
    Object.assign(perms.pending.peekMutations()[0] as object, { subjectId: 'bob' })
    await perms.pending.flush()

    expect(seen).toMatchObject([{ subjectId: 'alice', type: 'role.revoked' }])
  })
})

describe('a config object changed after the engine was built', () => {
  it('does not reach the engine of a later transaction', async () => {
    const config: IamEngineTypes.IConfig<string, string, string, string, AccessControl.Mode> = {
      adapter: bindable(new IamMemoryAdapter({ roles: [EDITOR] })),
      mode: 'production',
    }
    const engine = new IamEngine(config)
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    // `readonly` is a compile-time promise; a caller's code can still change the object.
    ;(config as { mode: AccessControl.Mode }).mode = 'development'

    // In development, `check()` answers a decision object, truthy even for a deny.
    expect(await engine.withTransaction({}).check('bob', 'edit', POST)).toBe(false)
  })
})

describe.each(['reject', 'throw'] as const)('a flush whose broadcast fails (%s)', (failure) => {
  it('rejects, keeps the entry, and sends it on the retry', async () => {
    const { can, engine, failWith, published } = setup({ alice: ['editor'] })
    expect(await can()).toBe(true)
    const perms = engine.withTransaction({})
    await perms.admin.revokeRole('alice', 'editor')
    failWith(failure)

    await expect(perms.pending.flush()).rejects.toThrow('remain buffered')
    expect(perms.pending.peek()).toEqual([{ kind: 'roles' }])
    // This engine is up to date either way; only the peers wait for the retry.
    expect(await can()).toBe(false)

    failWith(false)
    await perms.pending.flush()
    expect(published).toEqual([{ kind: 'roles' }])
    expect(perms.pending.size).toBe(0)
  })
})
