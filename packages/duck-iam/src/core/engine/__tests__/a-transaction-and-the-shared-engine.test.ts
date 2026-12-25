import { afterEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { createIamRedisInvalidator, type IamRedisInvalidator } from '../../../invalidators/redis'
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

describe('a flush whose first broadcast never settles', () => {
  const OPEN_POLICY: AccessControl.IPolicy = { algorithm: 'deny-overrides', id: 'p-open', name: 'p', rules: [] }

  it('clears every entry here at once, and rejects within adapterTimeoutMs, keeping the stuck entry', async () => {
    const store = new IamMemoryAdapter({ assignments: { alice: ['editor'] }, roles: [EDITOR] })
    const engine = new IamEngine({
      adapter: bindable(store),
      adapterTimeoutMs: 50,
      cacheTTL: 600,
      invalidator: {
        publish: (event) => (event.kind === 'policies' ? new Promise<void>(() => {}) : undefined),
        subscribe: () => () => {},
      },
      mode: 'production',
    })
    expect(await engine.can('alice', 'edit', POST)).toBe(true)
    const perms = engine.withTransaction({})
    await perms.admin.savePolicy(OPEN_POLICY)
    await perms.admin.revokeRole('alice', 'editor')
    expect(perms.pending.peek()).toEqual([{ kind: 'policies' }, { kind: 'roles' }])

    const startedAt = Date.now()
    const flushing = perms.pending.flush()
    flushing.catch(() => {})
    expect(await engine.can('alice', 'edit', POST)).toBe(false)

    await expect(flushing).rejects.toThrow('remain buffered')
    expect(Date.now() - startedAt).toBeLessThan(1_000)
    expect(perms.pending.peek()).toEqual([{ kind: 'policies' }])
  })
})

describe('a flush through the Redis invalidator whose publish fails', () => {
  /** A client whose `publish` fails while `failing` says so, and counts the messages it took. */
  function bus(failure: 'reject' | 'throw') {
    const state = { failing: true, sent: 0 }
    const client: IamRedisInvalidator.IPubSubLike = {
      publish() {
        if (!state.failing) {
          state.sent++
          return Promise.resolve(1)
        }
        if (failure === 'throw') throw new Error('connection lost')
        return Promise.reject(new Error('connection lost'))
      },
      subscribe() {},
      unsubscribe() {},
    }
    return { client, state }
  }

  it.each(['reject', 'throw'] as const)('rejects and keeps the entry for a retry (%s)', async (failure) => {
    const { client, state } = bus(failure)
    const reported: string[] = []
    const store = new IamMemoryAdapter({ assignments: { alice: ['editor'] }, roles: [EDITOR] })
    const engine = new IamEngine({
      adapter: bindable(store),
      cacheTTL: 600,
      invalidator: createIamRedisInvalidator({
        channel: `t-flush-${failure}`,
        client,
        onPublishError: (err) => void reported.push(err.message),
        secret: 'shared-secret',
      }),
      mode: 'production',
    })
    const perms = engine.withTransaction({})
    await perms.admin.revokeRole('alice', 'editor')

    await expect(perms.pending.flush()).rejects.toThrow('remain buffered')
    expect(perms.pending.peek()).toEqual([{ kind: 'roles' }])
    expect(reported).toEqual(['connection lost'])

    state.failing = false
    await perms.pending.flush()
    expect(state.sent).toBe(1)
    expect(perms.pending.size).toBe(0)
  })

  it('stays quiet outside a transaction: no rejection escapes, and only the invalidator reports', async () => {
    const { client } = bus('reject')
    const reported: string[] = []
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const unhandled: unknown[] = []
    const onUnhandled = (reason: unknown): void => void unhandled.push(reason)
    process.on('unhandledRejection', onUnhandled)
    try {
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({ assignments: { alice: ['editor'] }, roles: [EDITOR] }),
        invalidator: createIamRedisInvalidator({
          channel: 't-flush-quiet',
          client,
          onPublishError: (err) => void reported.push(err.message),
          secret: 'shared-secret',
        }),
        mode: 'production',
      })
      await engine.admin.revokeRole('alice', 'editor')
      await new Promise((resolve) => setTimeout(resolve, 20))
    } finally {
      process.off('unhandledRejection', onUnhandled)
    }
    expect(unhandled).toEqual([])
    expect(reported).toEqual(['connection lost'])
    expect(warn).not.toHaveBeenCalled()
  })
})
