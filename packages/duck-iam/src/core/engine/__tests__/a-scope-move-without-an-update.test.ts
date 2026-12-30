import { describe, expect, it } from 'vitest'
import { IamHttpAdapter } from '../../../adapters/http'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { withoutInPlaceUpdate } from '../../../test/adapter-capabilities'
import { fail } from '../../errors'
import type { AccessControl, IamAdapter, IamPrimitives } from '../../types'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

// An adapter with no `updateAssignmentScope` has its scope moves done by the engine, as a grant at the new scope and
// then a revoke at the old one. That move dropped a grant's time window and attributes, took a role list answered as
// text for one that holds the role, and lost the grant with no event when a write failed. A move must never leave a
// subject with access neither end allows, nor make a ban disappear.

const EDITOR: AccessControl.IRole = { id: 'editor', name: 'E', permissions: [{ action: 'edit', resource: 'post' }] }
const BANNED: AccessControl.IRole = { id: 'banned', name: 'B', permissions: [] }
/** Denies an edit to a holder of `banned`. */
const BAN: AccessControl.IPolicy = {
  algorithm: 'deny-overrides',
  id: 'p-ban',
  name: 'p-ban',
  rules: [
    {
      actions: ['edit'],
      conditions: { all: [{ field: 'action', operator: 'eq', value: 'edit' }] },
      effect: 'deny',
      id: 'ban',
      priority: 100,
      resources: ['post'],
    },
  ],
  targets: { roles: ['banned'] },
}
const POST = { attributes: {}, type: 'post' }
const HOUR = 3_600_000

const key = (subjectId: string, roleId: string, scope?: string): string => `${subjectId}|${roleId}|${scope ?? ''}`

/** A store of its own that keeps grant windows and attributes, and has no in-place scope update. */
class WindowedStore extends IamMemoryAdapter {
  override readonly storesGrantWindows = true
  readonly extras = new Map<string, IamAdapter.IAssignOptions>()
  now = (): number => Date.now()
  /** `'refuse'` throws a coded refusal, which wrote nothing; `'throw'` a lost connection, which may yet land. */
  failAssign: (scope?: string) => 'none' | 'refuse' | 'throw' = () => 'none'
  /** An error to throw after the grant was written, as a response lost after the store took the write. */
  failAfterWriting: (scope?: string) => Error | undefined = () => undefined

  constructor(seed: ConstructorParameters<typeof IamMemoryAdapter>[0] = { roles: [EDITOR] }) {
    super(seed)
    Object.defineProperty(this, 'updateAssignmentScope', { value: undefined })
  }

  private live(subjectId: string, roleId: string, scope?: string): boolean {
    const extra = this.extras.get(key(subjectId, roleId, scope))
    const now = this.now()
    return (
      !(extra?.startsAt && extra.startsAt.getTime() > now) && !(extra?.expiresAt && extra.expiresAt.getTime() <= now)
    )
  }

  override async assignRole(id: string, roleId: string, scope?: string, opts?: IamAdapter.IAssignOptions) {
    const failure = this.failAssign(scope)
    if (failure === 'refuse') throw fail('IAM_SCOPE_INVALID', { adapter: 'windowed', reason: 'empty' })
    if (failure === 'throw') throw new Error('store down')
    await super.assignRole(id, roleId, scope)
    const { attributes, expiresAt, startsAt } = opts ?? {}
    if (attributes || expiresAt || startsAt)
      this.extras.set(key(id, roleId, scope), { attributes, expiresAt, startsAt })
    const late = this.failAfterWriting(scope)
    if (late) throw late
  }

  override async revokeRole(id: string, roleId: string, scope?: string) {
    await super.revokeRole(id, roleId, scope)
    this.extras.delete(key(id, roleId, scope))
  }

  override async getSubjectRoles(id: string) {
    return (await super.getSubjectRoles(id)).filter((roleId) => this.live(id, roleId))
  }

  override async getSubjectScopedRoles(id: string) {
    return (await super.getSubjectScopedRoles(id))
      .filter((r) => this.live(id, r.role, r.scope))
      .map((r) => {
        const attributes = this.extras.get(key(id, r.role, r.scope))?.attributes
        return attributes ? { ...r, attributes } : r
      })
  }

  async getSubjectGrantBoundary(id: string): Promise<number | null> {
    const now = this.now()
    let next: number | null = null
    for (const [k, extra] of this.extras) {
      if (!k.startsWith(`${id}|`)) continue
      for (const at of [extra.startsAt?.getTime(), extra.expiresAt?.getTime()]) {
        if (at !== undefined && at > now && (next === null || at < next)) next = at
      }
    }
    return next
  }
}

function engineOver(adapter: IamAdapter.IAdapter) {
  const events: IamEngineTypes.IMutationEvent[] = []
  const engine = new IamEngine({
    adapter,
    hooks: { onMutation: (event) => void events.push(event) },
    mode: 'production',
  })
  return { engine, events }
}

const moves = [
  [
    'moveRoleScopes',
    (e: IamEngine, from?: string, to?: string, roleId = 'editor') =>
      e.admin.moveRoleScopes([{ fromScope: from, roleId, subjectId: 'alice', toScope: to }]),
  ],
  [
    'updateAssignmentScope',
    (e: IamEngine, from?: string, to?: string, roleId = 'editor') =>
      e.admin.updateAssignmentScope('alice', roleId, from, to),
  ],
] as const

/** An HTTP adapter over a server that answers `alice` holding `editor` at `org-1`, and the writes it was sent. */
function overHttp(config: { storesGrantWindows?: boolean } = {}) {
  const writes: string[] = []
  const json = (body: unknown, status = 200): Response =>
    ({
      json: async () => body,
      ok: status < 300,
      status,
      text: async () => JSON.stringify(body),
    }) as unknown as Response
  const fetch = (async (input: string, init?: RequestInit) => {
    const { pathname } = new URL(input)
    if ((init?.method ?? 'GET') !== 'GET') {
      writes.push(`${init?.method} ${pathname}`)
      return json(init?.method === 'PATCH' ? { moved: true } : {})
    }
    if (pathname === '/subjects/alice/scoped-roles') return json([{ role: 'editor', scope: 'org-1' }])
    if (pathname === '/roles') return json([EDITOR])
    if (pathname === '/roles/editor') return json(EDITOR)
    if (pathname === '/policies' || pathname === '/subjects/alice/roles') return json([])
    if (pathname === '/subjects/alice/attributes') return json({})
    return json({ error: 'not found' }, 404)
  }) as unknown as typeof globalThis.fetch
  const adapter = new IamHttpAdapter({
    allowedHosts: ['iam.example.com'],
    baseUrl: 'https://iam.example.com',
    fetch,
    timeoutMs: 0,
    ...config,
  })
  return { adapter, writes }
}

describe.each(moves)('%s, done as a grant and a revoke', (_name, move) => {
  it('refuses to move a grant while the subject holds one with a time window, and writes nothing', async () => {
    const store = new WindowedStore()
    const { engine } = engineOver(store)
    await engine.admin.assignRole('alice', 'editor', 'org-1', { expiresAt: new Date(Date.now() + HOUR) })

    await expect(move(engine, 'org-1', 'org-2')).rejects.toMatchObject({
      code: 'IAM_ENGINE_SCOPE_MOVE_FAILED',
      meta: { reason: 'time-boxed' },
    })
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'editor', scope: 'org-1' }])
    expect(store.extras.get(key('alice', 'editor', 'org-2'))).toBeUndefined()
  })

  // The window is read first: a grant that ends between the two reads reads as held, and then as holding no window.
  it('reads the window before the grant, so a grant that ends between the reads does not come back permanent', async () => {
    const store = new WindowedStore()
    const { engine } = engineOver(store)
    const ends = Date.now() + HOUR
    await engine.admin.assignRole('alice', 'editor', 'org-1', { expiresAt: new Date(ends) })
    const read = store.getSubjectScopedRoles.bind(store)
    store.getSubjectScopedRoles = async (id: string) => {
      const rows = await read(id)
      store.now = () => ends + 1
      return rows
    }

    await expect(move(engine, 'org-1', 'org-2')).rejects.toMatchObject({ meta: { reason: 'time-boxed' } })
    expect(await read('alice')).toEqual([])
  })

  it('refuses while the adapter cannot say whether a grant has a time window, and writes nothing', async () => {
    const store = new WindowedStore()
    await store.assignRole('alice', 'editor', 'org-1', { expiresAt: new Date(Date.now() + HOUR) })
    Object.defineProperty(store, 'getSubjectGrantBoundary', { value: undefined })
    const { engine, events } = engineOver(store)

    await expect(move(engine, 'org-1', 'org-2')).rejects.toMatchObject({
      code: 'IAM_ENGINE_SCOPE_MOVE_FAILED',
      meta: { reason: 'window-unknown' },
    })
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'editor', scope: 'org-1' }])
    expect(store.extras.get(key('alice', 'editor', 'org-1'))?.expiresAt).toBeInstanceOf(Date)
    expect(events).toEqual([])
  })

  // A revoke with no scope takes the role at every scope, and only the unscoped grant would be granted again.
  it('refuses to move an unscoped grant, so a ban the subject holds at a scope stays', async () => {
    const store = new WindowedStore({ policies: [BAN], roles: [EDITOR, BANNED] })
    const { engine, events } = engineOver(store)
    await engine.admin.assignRole('alice', 'editor')
    await engine.admin.assignRole('alice', 'banned')
    await engine.admin.assignRole('alice', 'banned', 'org-x')
    events.length = 0

    await expect(move(engine, undefined, 'org-2', 'banned')).rejects.toMatchObject({
      code: 'IAM_ENGINE_SCOPE_MOVE_FAILED',
      meta: { reason: 'unscoped' },
    })
    expect((await store.getSubjectRoles('alice')).sort()).toEqual(['banned', 'editor'])
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'banned', scope: 'org-x' }])
    expect(events).toEqual([])
    expect(await engine.can('alice', 'edit', POST, undefined, 'org-x')).toBe(false)
  })

  // No read can show there is no such scoped grant: one from a replica that is behind misses a ban granted a moment
  // ago, and one granted after the read is taken all the same.
  it('refuses to move an unscoped grant when the read of scoped grants misses a ban', async () => {
    const store = new WindowedStore({ policies: [BAN], roles: [EDITOR, BANNED] })
    const { engine, events } = engineOver(store)
    await engine.admin.assignRole('alice', 'editor')
    await engine.admin.assignRole('alice', 'banned')
    await engine.admin.assignRole('alice', 'banned', 'org-x')
    const read = store.getSubjectScopedRoles.bind(store)
    store.getSubjectScopedRoles = async () => []
    events.length = 0

    await expect(move(engine, undefined, 'org-2', 'banned')).rejects.toMatchObject({ meta: { reason: 'unscoped' } })
    expect(await read('alice')).toEqual([{ role: 'banned', scope: 'org-x' }])
    expect(events).toEqual([])
    store.getSubjectScopedRoles = read
    expect(await engine.can('alice', 'edit', POST, undefined, 'org-x')).toBe(false)
  })

  it('moves a scoped grant to no scope, which revokes only that scope', async () => {
    const store = new WindowedStore({ policies: [BAN], roles: [EDITOR, BANNED] })
    const { engine } = engineOver(store)
    await engine.admin.assignRole('alice', 'banned', 'org-x')
    await engine.admin.assignRole('alice', 'banned', 'org-y')

    await move(engine, 'org-x', undefined, 'banned')

    expect(await store.getSubjectRoles('alice')).toEqual(['banned'])
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'banned', scope: 'org-y' }])
  })

  it('keeps the attributes of the grant it moves', async () => {
    const store = new WindowedStore()
    const { engine } = engineOver(store)
    const attributes: IamPrimitives.Attributes = { department: 'sales' }
    await engine.admin.assignRole('alice', 'editor', 'org-1', { attributes })

    await move(engine, 'org-1', 'org-2')

    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ attributes, role: 'editor', scope: 'org-2' }])
  })

  it('refuses a role list answered as text, and grants nothing', async () => {
    const store = new WindowedStore()
    Object.defineProperty(store, 'getSubjectRoles', { value: async () => 'editor-in-chief' })
    const { engine } = engineOver(store)

    await expect(move(engine, undefined, 'org-2')).rejects.toMatchObject({ code: 'IAM_VALIDATION_FAILED' })
    expect(await store.getSubjectScopedRoles('alice')).toEqual([])
  })

  it('writes nothing more when the new grant is refused, and says the move is restored', async () => {
    const store = new WindowedStore()
    const { engine, events } = engineOver(store)
    const attributes: IamPrimitives.Attributes = { department: 'sales' }
    await engine.admin.assignRole('alice', 'editor', 'org-1', { attributes })
    events.length = 0
    store.failAssign = (scope) => (scope === 'org-2' ? 'refuse' : 'none')

    await expect(move(engine, 'org-1', 'org-2')).rejects.toMatchObject({
      cause: { code: 'IAM_SCOPE_INVALID' },
      code: 'IAM_ENGINE_SCOPE_MOVE_FAILED',
      meta: { reason: 'restored' },
    })
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ attributes, role: 'editor', scope: 'org-1' }])
    expect(events).toEqual([])
    expect(await engine.can('alice', 'edit', POST, undefined, 'org-1')).toBe(true)
  })

  // A grant that failed with no refusal may still land, so the old one is kept: the subject may hold both, never none.
  it('keeps the old grant when the new one may still land, and says the move is unsettled', async () => {
    const store = new WindowedStore()
    const { engine, events } = engineOver(store)
    await engine.admin.assignRole('alice', 'editor', 'org-1')
    events.length = 0
    store.failAssign = (scope) => (scope === 'org-2' ? 'throw' : 'none')

    await expect(move(engine, 'org-1', 'org-2')).rejects.toMatchObject({
      cause: { message: 'store down' },
      code: 'IAM_ENGINE_SCOPE_MOVE_FAILED',
      meta: { reason: 'unsettled' },
    })
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'editor', scope: 'org-1' }])
    expect(events).toEqual([])
  })

  // A coded error is no proof that nothing was written: a response too large to read, or a 408 or 499 from a proxy,
  // comes after the request may have reached the store.
  it.each([
    ['a response too large to read', fail('IAM_HTTP_RESPONSE_TOO_LARGE', { capBytes: 1 })],
    ['a 408', fail('IAM_HTTP_RESPONSE_ERROR', { body: '', status: 408 })],
    ['a 499', fail('IAM_HTTP_RESPONSE_ERROR', { body: '', status: 499 })],
  ])('keeps the old grant after %s, which may follow a grant that landed', async (_what, error) => {
    const store = new WindowedStore()
    const { engine } = engineOver(store)
    await engine.admin.assignRole('alice', 'editor', 'org-1')
    store.failAfterWriting = (scope) => (scope === 'org-2' ? error : undefined)

    await expect(move(engine, 'org-1', 'org-2')).rejects.toMatchObject({ cause: error, meta: { reason: 'unsettled' } })
    expect(await store.getSubjectScopedRoles('alice')).toEqual([
      { role: 'editor', scope: 'org-1' },
      { role: 'editor', scope: 'org-2' },
    ])
  })
})

// An adapter that refuses some grants at write time, as the HTTP adapter refuses one whose revoke URL is too long,
// says so through `assertWritableGrant`. The engine asks it of both ends of a move before the first write: refused
// after it, the grant was gone, a ban with it, and a refusal of the old grant left nothing to put back.
describe.each(moves)('%s, over an adapter that refuses some grants', (_name, move) => {
  /** A WindowedStore that refuses every grant at `refused`, and records each write it was asked for. */
  function refusing(refused: string) {
    const store = new WindowedStore({ roles: [EDITOR, BANNED], policies: [BAN] })
    const writes: string[] = []
    const revoke = store.revokeRole.bind(store)
    store.revokeRole = async (id: string, roleId: string, scope?: string) => {
      writes.push(`revoke ${roleId}@${scope}`)
      await revoke(id, roleId, scope)
    }
    Object.assign(store, {
      assertWritableGrant(_subjectId: string, _roleId: string, scope?: string) {
        if (scope === refused) throw fail('IAM_HTTP_ID_INVALID', { field: 'revoke url', reason: 'url-too-long' })
      },
    })
    store.failAssign = (scope) => (scope === refused ? 'refuse' : 'none')
    return { store, writes }
  }

  it('refuses before any write a move to a grant the adapter would refuse, and keeps the ban', async () => {
    const { store, writes } = refusing('org-2')
    const { engine, events } = engineOver(store)
    await store.assignRole('alice', 'banned', 'org-1')
    await expect(move(engine, 'org-1', 'org-2', 'banned')).rejects.toMatchObject({ code: 'IAM_HTTP_ID_INVALID' })
    expect(writes).toEqual([])
    expect(events).toEqual([])
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'banned', scope: 'org-1' }])
  })

  it('refuses before any write a move whose old grant the adapter would refuse', async () => {
    const { store, writes } = refusing('legacy')
    const { engine } = engineOver(store)
    await IamMemoryAdapter.prototype.assignRole.call(store, 'alice', 'banned', 'legacy')
    await expect(move(engine, 'legacy', 'org-2', 'banned')).rejects.toMatchObject({ code: 'IAM_HTTP_ID_INVALID' })
    expect(writes).toEqual([])
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'banned', scope: 'legacy' }])
  })
})

describe('admin.assignRoles over an adapter that refuses some grants', () => {
  it('asks the adapter of every row before the first grant, so none lands', async () => {
    const store = new WindowedStore()
    const asked: string[] = []
    Object.assign(store, {
      assertWritableGrant(subjectId: string, roleId: string, scope?: string) {
        asked.push(`${subjectId}:${roleId}@${scope}`)
        if (scope === 'org-2') throw fail('IAM_HTTP_ID_INVALID', { field: 'revoke url', reason: 'url-too-long' })
      },
    })
    const { engine } = engineOver(store)
    await expect(
      engine.admin.assignRoles([
        { roleId: 'editor', scope: 'org-1', subjectId: 'alice' },
        { roleId: 'editor', scope: 'org-2', subjectId: 'alice' },
      ]),
    ).rejects.toMatchObject({ code: 'IAM_HTTP_ID_INVALID' })
    expect(asked).toEqual(['alice:editor@org-1', 'alice:editor@org-2'])
    expect(await store.getSubjectScopedRoles('alice')).toEqual([])
  })
})

describe.each(moves)('%s over a shipped adapter with no in-place update', (_name, move) => {
  // Since 6.0.1 the HTTP adapter moves a grant itself, in one PATCH the server applies whole, windows or not.
  it.each([undefined, false])('moves over HTTP in one PATCH, storesGrantWindows %s', async (storesGrantWindows) => {
    const { adapter, writes } = overHttp(storesGrantWindows === undefined ? {} : { storesGrantWindows })

    await move(new IamEngine({ adapter }), 'org-1', 'org-2')

    expect(writes).toEqual(['PATCH /subjects/alice/roles/editor'])
  })

  it('moves over the memory adapter, which keeps no grant windows', async () => {
    const adapter = withoutInPlaceUpdate(new IamMemoryAdapter({ roles: [EDITOR] }))
    await adapter.assignRole('alice', 'editor', 'org-1')

    await move(new IamEngine({ adapter }), 'org-1', 'org-2')

    expect(await adapter.getSubjectScopedRoles('alice')).toEqual([{ role: 'editor', scope: 'org-2' }])
  })
})

describe("the HTTP adapter's storesGrantWindows option", () => {
  it('refuses a value that is not a boolean', () => {
    let error: unknown
    try {
      overHttp({ storesGrantWindows: 'no' as unknown as boolean })
    } catch (err) {
      error = err
    }
    expect(error).toMatchObject({ code: 'IAM_HTTP_OPTION_INVALID', meta: { field: 'storesGrantWindows' } })
  })
})

// The engine's own move revoked the old grant and then granted the new one. For a ban that left a moment with the ban at
// neither scope, so checks at both allowed, and a revoke that landed and then failed left it at neither for good.
// Every grant is now written at its new scope before the old one is taken.
describe.each(moves)('%s of a ban, done as two writes', (_name, move) => {
  /** A WindowedStore where alice may edit, banned at org-1, that asks after each write where the ban holds. */
  function watched() {
    const store = new WindowedStore({ policies: [BAN], roles: [EDITOR, BANNED] })
    const reader = new IamEngine({ adapter: store, cacheTTL: 0, mode: 'production' })
    const seen: string[] = []
    const after = async (what: string) => {
      const at = async (scope: string) => ((await reader.can('alice', 'edit', POST, undefined, scope)) ? '-' : 'x')
      seen.push(`${what} ${await at('org-1')}${await at('org-2')}`)
    }
    const assign = store.assignRole.bind(store)
    const revoke = store.revokeRole.bind(store)
    store.assignRole = async (id, roleId, scope, opts) => {
      await assign(id, roleId, scope, opts)
      await after(`+${scope}`)
    }
    store.revokeRole = async (id, roleId, scope) => {
      await revoke(id, roleId, scope)
      await after(`-${scope}`)
    }
    return { reader, seen, store }
  }

  it('grants the ban at the new scope before revoking it at the old one, so it holds somewhere throughout', async () => {
    const { seen, store } = watched()
    await IamMemoryAdapter.prototype.assignRole.call(store, 'alice', 'editor')
    await IamMemoryAdapter.prototype.assignRole.call(store, 'alice', 'banned', 'org-1')
    const { engine, events } = engineOver(store)

    await move(engine, 'org-1', 'org-2', 'banned')

    // `x` is a scope where the ban holds, for org-1 and then org-2.
    expect(seen).toEqual(['+org-2 xx', '-org-1 -x'])
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'banned', scope: 'org-2' }])
    expect(events).toMatchObject([
      { fromScope: 'org-1', roleId: 'banned', toScope: 'org-2', type: 'role.scope-changed' },
    ])
  })

  // Held at both scopes for a moment, a role that grants allows at each scope what one end of the move allows there.
  it('grants a role that grants at the new scope first too', async () => {
    const { seen, store } = watched()
    await IamMemoryAdapter.prototype.assignRole.call(store, 'alice', 'editor', 'org-1')
    const { engine } = engineOver(store)

    await move(engine, 'org-1', 'org-2')

    expect(seen).toEqual(['+org-2 --', '-org-1 x-'])
  })

  // Taken back, the new grant could be one the subject held before the move, and a ban with it. That grant was no
  // change, so no event says it was made.
  it('keeps the ban at both scopes when the old one is refused, and says the move is unsettled', async () => {
    const { store } = watched()
    await IamMemoryAdapter.prototype.assignRole.call(store, 'alice', 'banned', 'org-1')
    await IamMemoryAdapter.prototype.assignRole.call(store, 'alice', 'banned', 'org-2')
    const { engine, events } = engineOver(store)
    const refusal = fail('IAM_SCOPE_INVALID', { adapter: 'windowed', reason: 'empty' })
    Object.assign(store, {
      revokeRole: async () => {
        throw refusal
      },
    })

    await expect(move(engine, 'org-1', 'org-2', 'banned')).rejects.toMatchObject({
      cause: refusal,
      code: 'IAM_ENGINE_SCOPE_MOVE_FAILED',
      meta: { reason: 'unsettled' },
    })
    expect(await store.getSubjectScopedRoles('alice')).toEqual([
      { role: 'banned', scope: 'org-1' },
      { role: 'banned', scope: 'org-2' },
    ])
    expect(events).toEqual([])
  })

  it('keeps the ban at both scopes when the old one may still be revoked, and says the move is unsettled', async () => {
    const { store } = watched()
    await IamMemoryAdapter.prototype.assignRole.call(store, 'alice', 'banned', 'org-1')
    const { engine, events } = engineOver(store)
    Object.assign(store, {
      revokeRole: async () => {
        throw new Error('store down')
      },
    })

    await expect(move(engine, 'org-1', 'org-2', 'banned')).rejects.toMatchObject({
      cause: { message: 'store down' },
      code: 'IAM_ENGINE_SCOPE_MOVE_FAILED',
      meta: { reason: 'unsettled' },
    })
    expect(await store.getSubjectScopedRoles('alice')).toEqual([
      { role: 'banned', scope: 'org-1' },
      { role: 'banned', scope: 'org-2' },
    ])
    expect(events).toMatchObject([{ roleId: 'banned', scope: 'org-2', type: 'role.assigned' }])
  })
})

// A revoke that lands in the store and then fails, as one that runs out its time does, threw with the error of the
// revoke alone, and the move went on as if it had not landed.
describe.each(moves)('%s, when the revoke lands and then fails', (_name, move) => {
  /** Makes each revoke throw, after it was written when `landed`; `revoked()` says whether one was asked for. */
  function landsThenFails(store: WindowedStore, landed: boolean) {
    const revoke = store.revokeRole.bind(store)
    let asked = false
    store.revokeRole = async (id, roleId, scope) => {
      asked = true
      if (landed) await revoke(id, roleId, scope)
      throw new Error('timed out')
    }
    return { revoked: () => asked }
  }

  it('reads the old grant again, finds it gone, and finishes the move', async () => {
    const store = new WindowedStore()
    await IamMemoryAdapter.prototype.assignRole.call(store, 'alice', 'editor', 'org-1')
    const { engine, events } = engineOver(store)
    landsThenFails(store, true)

    await move(engine, 'org-1', 'org-2')

    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'editor', scope: 'org-2' }])
    expect(events).toMatchObject([{ fromScope: 'org-1', toScope: 'org-2', type: 'role.scope-changed' }])
  })

  it('says the move is unsettled when the old grant still reads as held, and keeps both', async () => {
    const store = new WindowedStore()
    await IamMemoryAdapter.prototype.assignRole.call(store, 'alice', 'editor', 'org-1')
    const { engine, events } = engineOver(store)
    landsThenFails(store, false)

    await expect(move(engine, 'org-1', 'org-2')).rejects.toMatchObject({
      cause: { message: 'timed out' },
      code: 'IAM_ENGINE_SCOPE_MOVE_FAILED',
      meta: { reason: 'unsettled' },
    })
    expect(await store.getSubjectScopedRoles('alice')).toEqual([
      { role: 'editor', scope: 'org-1' },
      { role: 'editor', scope: 'org-2' },
    ])
    expect(events).toMatchObject([{ roleId: 'editor', scope: 'org-2', type: 'role.assigned' }])
  })

  it('says the move is unsettled when the old grant cannot be read again', async () => {
    const store = new WindowedStore()
    await IamMemoryAdapter.prototype.assignRole.call(store, 'alice', 'editor', 'org-1')
    const { engine } = engineOver(store)
    const { revoked } = landsThenFails(store, true)
    const scoped = store.getSubjectScopedRoles.bind(store)
    store.getSubjectScopedRoles = async (id) => {
      if (revoked()) throw new Error('replica down')
      return scoped(id)
    }

    await expect(move(engine, 'org-1', 'org-2')).rejects.toMatchObject({ meta: { reason: 'unsettled' } })
    expect(await scoped('alice')).toEqual([{ role: 'editor', scope: 'org-2' }])
  })
})

/** A role that grants an edit, and that a deny of edits targets: holding it both adds and takes away. */
const CONTRACTOR: AccessControl.IRole = {
  id: 'contractor',
  name: 'C',
  permissions: [{ action: 'read', resource: 'post' }],
}
const NO_EDIT_FOR_CONTRACTORS: AccessControl.IPolicy = {
  ...BAN,
  id: 'p-contractor',
  targets: { roles: ['contractor'] },
}
/** A role with a permission of its own that a deny names by a condition on its holders. */
const INTERN: AccessControl.IRole = { id: 'intern', name: 'I', permissions: [{ action: 'read', resource: 'post' }] }
const NO_EDIT_FOR_INTERNS: AccessControl.IPolicy = {
  ...BAN,
  id: 'p-intern',
  rules: [
    {
      ...BAN.rules[0],
      conditions: { all: [{ field: 'subject.roles', operator: 'contains', value: 'intern' }] },
    } as AccessControl.IRule,
  ],
  targets: undefined,
}
/** A role with no permissions of its own, which a policy lets edit. */
const REVIEWER: AccessControl.IRole = { id: 'reviewer', name: 'R', permissions: [] }
const REVIEWERS_EDIT: AccessControl.IPolicy = {
  ...BAN,
  id: 'p-reviewer',
  rules: [{ ...BAN.rules[0], effect: 'allow', id: 'review' } as AccessControl.IRule],
  targets: { roles: ['reviewer'] },
}

/** A WindowedStore whose `withTransaction` writes to the store itself. */
function transactionalStore(seed: ConstructorParameters<typeof IamMemoryAdapter>[0]) {
  const store = new WindowedStore(seed)
  Object.assign(store, { withClient: () => store })
  return store
}

/** Grants `alice` each `role@scope` straight in the store, past the engine. */
async function holding(store: IamMemoryAdapter, ...grants: [string, string?][]) {
  for (const [roleId, scope] of grants) await IamMemoryAdapter.prototype.assignRole.call(store, 'alice', roleId, scope)
}

/**
 * Records, after each write to `store`, whether `alice` may edit at org-1 and at org-2, as `a` or `d` each.
 * `policyCombine` is the reader's, as the engine that moves never checks.
 */
function watching(store: WindowedStore, policyCombine?: AccessControl.PolicyCombine) {
  const reader = new IamEngine({
    adapter: store,
    cacheTTL: 0,
    mode: 'production',
    ...(policyCombine && { policyCombine }),
  })
  const seen: string[] = []
  const now = async (): Promise<string> => {
    const at = async (scope: string) => ((await reader.can('alice', 'edit', POST, undefined, scope)) ? 'a' : 'd')
    return `${await at('org-1')}${await at('org-2')}`
  }
  const assign = store.assignRole.bind(store)
  const revoke = store.revokeRole.bind(store)
  store.assignRole = async (id, roleId, scope, opts) => {
    await assign(id, roleId, scope, opts)
    seen.push(`+${roleId}@${scope} ${await now()}`)
  }
  store.revokeRole = async (id, roleId, scope) => {
    await revoke(id, roleId, scope)
    seen.push(`-${roleId}@${scope} ${await now()}`)
  }
  return { now, seen }
}

/** Whether every state `seen` allows, at each scope, only what `before` or `after` allows there. */
function neverMoreThanAnEnd(seen: readonly string[], before: string, after: string): boolean {
  return seen.every((line) => {
    const state = line.split(' ')[1] ?? ''
    return [...state].every((at, i) => at === 'd' || before[i] === 'a' || after[i] === 'a')
  })
}

const notAtomic = { code: 'IAM_ENGINE_SCOPE_MOVE_FAILED', meta: { reason: 'not-atomic' } }

// What a role does was read from the policies, and no reading of them is complete: a role that grants and is denied
// as well was refused, and one a deny names in a way the reading missed was revoked first. Every grant now goes to its
// new scope first, so at each scope the subject holds what it held before and after together for a moment.
describe.each(moves)('%s, done as two writes, whatever the role does', (_name, move) => {
  it('moves a role that both grants and is denied, and no write allows more than an end of the move', async () => {
    const store = transactionalStore({ policies: [NO_EDIT_FOR_CONTRACTORS], roles: [EDITOR, CONTRACTOR] })
    await holding(store, ['editor'], ['contractor', 'org-1'])
    const { now, seen } = watching(store)
    const { engine } = engineOver(store)
    const before = await now()

    await move(engine, 'org-1', 'org-2', 'contractor')

    expect([before, await now()]).toEqual(['da', 'ad'])
    expect(seen).toEqual(['+contractor@org-2 dd', '-contractor@org-1 ad'])
    expect(neverMoreThanAnEnd(seen, before, 'ad')).toBe(true)
  })

  // The condition reads the subject's roles at every scope, so the deny holds at both. Revoked first, the role was
  // held nowhere for a moment, and both scopes allowed.
  it('moves a role a deny names by a condition under the and combine, the default, and the deny holds throughout', async () => {
    const store = transactionalStore({ policies: [NO_EDIT_FOR_INTERNS], roles: [EDITOR, INTERN] })
    await holding(store, ['editor'], ['intern', 'org-1'])
    const { now, seen } = watching(store, 'and')
    const { engine } = engineOver(store)
    expect(await now()).toBe('dd')

    await move(engine, 'org-1', 'org-2', 'intern')

    expect(seen).toEqual(['+intern@org-2 dd', '-intern@org-1 dd'])
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'intern', scope: 'org-2' }])
  })

  it('moves a role with no permissions that a policy lets edit, and no write allows more', async () => {
    const store = transactionalStore({ policies: [REVIEWERS_EDIT], roles: [REVIEWER] })
    await holding(store, ['reviewer', 'org-1'])
    const { now, seen } = watching(store)
    const { engine } = engineOver(store)

    await move(engine, 'org-1', 'org-2', 'reviewer')

    expect(seen).toEqual(['+reviewer@org-2 aa', '-reviewer@org-1 da'])
    expect(neverMoreThanAnEnd(seen, 'ad', 'da')).toBe(true)
    expect(await now()).toBe('da')
  })

  it('moves a role whose policies cannot be read, as no read is asked', async () => {
    const store = transactionalStore({ policies: [BAN], roles: [EDITOR, BANNED] })
    await holding(store, ['banned', 'org-1'])
    const { engine } = engineOver(store)
    store.listPolicies = async () => {
      throw new Error('policies table down')
    }

    await move(engine, 'org-1', 'org-2', 'banned')
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'banned', scope: 'org-2' }])
  })
})

/** A WindowedStore whose scope match ignores what `same` folds away, as a MySQL collation ignores case. */
function blindTo(same: (scope: string) => string) {
  const store = transactionalStore({ policies: [BAN], roles: [EDITOR, BANNED] })
  const stored = (id: string, roleId: string, scope?: string) =>
    IamMemoryAdapter.prototype.getSubjectScopedRoles
      .call(store, id)
      .then((rows) => rows.find((r) => r.role === roleId && scope !== undefined && same(r.scope) === same(scope)))
  const assign = store.assignRole.bind(store)
  const revoke = store.revokeRole.bind(store)
  store.assignRole = async (id, roleId, scope, opts) => {
    if ((await stored(id, roleId, scope)) === undefined) await assign(id, roleId, scope, opts)
  }
  store.revokeRole = async (id, roleId, scope) => {
    await revoke(id, roleId, (await stored(id, roleId, scope))?.scope ?? scope)
  }
  return { store }
}

// A grant at a scope the store takes for the old one was no write, and the revoke of the old one then took the ban.
describe.each(moves)('%s of a ban, to a scope the store may take for the old one', (_name, move) => {
  it('refuses a move between scopes that differ only in case outside a transaction, and keeps the ban', async () => {
    const { store } = blindTo((s) => s.toLowerCase())
    await holding(store, ['banned', 'org-1'])
    const { engine, events } = engineOver(store)

    await expect(move(engine, 'org-1', 'ORG-1', 'banned')).rejects.toMatchObject(notAtomic)
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'banned', scope: 'org-1' }])
    expect(events).toEqual([])
  })

  it.each([
    ['a trailing space', 'org-1 '],
    ['an accent', 'orǵ-1'],
  ])('refuses a move to a scope that differs by %s too', async (_what, toScope) => {
    const { store } = blindTo((s) => s.toLowerCase())
    await holding(store, ['banned', 'org-1'])
    const { engine } = engineOver(store)

    await expect(move(engine, 'org-1', toScope, 'banned')).rejects.toMatchObject(notAtomic)
  })

  it('grants the ban again when the store took the two scopes for one, and the move holds', async () => {
    const { store } = blindTo((s) => s.replace('_', '-'))
    await holding(store, ['banned', 'org-1'])
    const { engine } = engineOver(store)

    await move(engine, 'org-1', 'org_1', 'banned')
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'banned', scope: 'org_1' }])
  })

  it('says the move is unsettled when granting the ban again fails', async () => {
    const { store } = blindTo((s) => s.replace('_', '-'))
    await holding(store, ['banned', 'org-1'])
    const { engine, events } = engineOver(store)
    const assign = store.assignRole.bind(store)
    let calls = 0
    store.assignRole = async (id, roleId, scope, opts) => {
      calls += 1
      if (calls > 1) throw fail('IAM_SCOPE_INVALID', { adapter: 'blind', reason: 'empty' })
      await assign(id, roleId, scope, opts)
    }

    await expect(move(engine, 'org-1', 'org_1', 'banned')).rejects.toMatchObject({
      code: 'IAM_ENGINE_SCOPE_MOVE_FAILED',
      meta: { reason: 'unsettled' },
    })
    // The grant and the revoke both returned; the events say so, in the order they were written.
    expect(events).toMatchObject([
      { roleId: 'banned', scope: 'org_1', type: 'role.assigned' },
      { roleId: 'banned', scope: 'org-1', type: 'role.revoked' },
    ])
    expect(events).toHaveLength(2)
  })

  it('moves between scopes that differ only in case inside a transaction', async () => {
    const { store } = blindTo((s) => s.toLowerCase())
    await holding(store, ['banned', 'org-1'])
    const { engine } = engineOver(store)

    await engine.withTransaction(store).admin.updateAssignmentScope('alice', 'banned', 'org-1', 'ORG-1')
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'banned', scope: 'ORG-1' }])
  })
})

// A batch that moved a ban and a grant of one subject left a scope with the grant and no ban, in either row order, and
// no order of the rows closes every such gap. No store moves a batch in one statement, so outside a transaction a batch
// that moves more than one role of a subject is refused before any write.
describe('moveRoleScopes of a ban and a grant of one subject', () => {
  const rowsIn = (order: 'ban last' | 'ban first') => {
    const rows = [
      { fromScope: 'org-1', roleId: 'editor', subjectId: 'alice', toScope: 'org-2' },
      { fromScope: 'org-1', roleId: 'banned', subjectId: 'alice', toScope: 'org-2' },
    ]
    return order === 'ban last' ? rows : rows.reverse()
  }
  const refused = { ...notAtomic, meta: { reason: 'not-atomic', subjectId: 'alice' } }

  it.each(['ban last', 'ban first'] as const)(
    'refuses the batch outside a transaction and writes nothing, as two writes (%s)',
    async (order) => {
      const store = transactionalStore({ policies: [BAN], roles: [EDITOR, BANNED] })
      await holding(store, ['editor', 'org-1'], ['banned', 'org-1'])
      const { seen } = watching(store)
      const { engine, events } = engineOver(store)

      await expect(engine.admin.moveRoleScopes(rowsIn(order))).rejects.toMatchObject(refused)
      expect(seen).toEqual([])
      expect(events).toEqual([])
    },
  )

  it('moves the batch inside a transaction, as two writes', async () => {
    const store = transactionalStore({ policies: [BAN], roles: [EDITOR, BANNED] })
    await holding(store, ['editor', 'org-1'], ['banned', 'org-1'])
    const { engine, events } = engineOver(store)

    const tx = engine.withTransaction(store)
    const result = await tx.admin.moveRoleScopes(rowsIn('ban last'))
    await tx.pending.flush()

    expect(result.outcomes.map((o) => o.row.roleId)).toEqual(['editor', 'banned'])
    expect(await store.getSubjectScopedRoles('alice')).toEqual([
      { role: 'editor', scope: 'org-2' },
      { role: 'banned', scope: 'org-2' },
    ])
    expect(events.map((e) => e.type)).toEqual(['role.scope-changed', 'role.scope-changed'])
  })

  it('refuses the batch over an adapter that moves each row itself, outside a transaction, and moves nothing', async () => {
    const adapter = new IamMemoryAdapter({ policies: [BAN], roles: [EDITOR, BANNED] })
    Object.assign(adapter, { withClient: () => adapter })
    await holding(adapter, ['editor', 'org-1'], ['banned', 'org-1'])
    const engine = new IamEngine({ adapter, mode: 'production' })

    await expect(engine.admin.moveRoleScopes(rowsIn('ban last'))).rejects.toMatchObject(refused)
    expect(await adapter.getSubjectScopedRoles('alice')).toEqual([
      { role: 'editor', scope: 'org-1' },
      { role: 'banned', scope: 'org-1' },
    ])

    await engine.withTransaction(adapter).admin.moveRoleScopes(rowsIn('ban last'))
    expect(await adapter.getSubjectScopedRoles('alice')).toEqual([
      { role: 'editor', scope: 'org-2' },
      { role: 'banned', scope: 'org-2' },
    ])
  })

  it('refuses two grants of one subject as well, as their order is not read', async () => {
    const adapter = new IamMemoryAdapter({ roles: [EDITOR, CONTRACTOR] })
    await holding(adapter, ['editor', 'org-1'], ['contractor', 'org-1'])
    const engine = new IamEngine({ adapter, mode: 'production' })

    await expect(
      engine.admin.moveRoleScopes([
        { fromScope: 'org-1', roleId: 'editor', subjectId: 'alice', toScope: 'org-2' },
        { fromScope: 'org-1', roleId: 'contractor', subjectId: 'alice', toScope: 'org-2' },
      ]),
    ).rejects.toMatchObject(refused)
  })

  it('CONTROL: moves one role of each of two subjects, and one role of a subject at two scopes', async () => {
    const adapter = new IamMemoryAdapter({ roles: [EDITOR, BANNED] })
    await holding(adapter, ['editor', 'org-1'], ['editor', 'org-3'])
    await IamMemoryAdapter.prototype.assignRole.call(adapter, 'bob', 'banned', 'org-1')
    const engine = new IamEngine({ adapter, mode: 'production' })

    await engine.admin.moveRoleScopes([
      { fromScope: 'org-1', roleId: 'editor', subjectId: 'alice', toScope: 'org-2' },
      { fromScope: 'org-3', roleId: 'editor', subjectId: 'alice', toScope: 'org-4' },
      { fromScope: 'org-1', roleId: 'banned', subjectId: 'bob', toScope: 'org-2' },
    ])
    expect((await adapter.getSubjectScopedRoles('alice')).map((r) => r.scope)).toEqual(['org-2', 'org-4'])
    expect(await adapter.getSubjectScopedRoles('bob')).toEqual([{ role: 'banned', scope: 'org-2' }])
  })
})

// A move whose removal failed after others were removed reported those as revoked, with no word of the grant written
// at their new scope, though the store held it.
describe('moveRoleScopes when a removal fails after others landed', () => {
  it('reads the grants already removed at their new scopes, and the events match the store', async () => {
    const store = new WindowedStore({ roles: [EDITOR] })
    await holding(store, ['editor', 'org-1'])
    await IamMemoryAdapter.prototype.assignRole.call(store, 'bob', 'editor', 'org-3')
    const revoke = store.revokeRole.bind(store)
    const refusal = fail('IAM_SCOPE_INVALID', { adapter: 'windowed', reason: 'empty' })
    store.revokeRole = async (id, roleId, scope) => {
      if (id === 'bob') throw refusal
      await revoke(id, roleId, scope)
    }
    const { engine, events } = engineOver(store)

    await expect(
      engine.admin.moveRoleScopes([
        { fromScope: 'org-1', roleId: 'editor', subjectId: 'alice', toScope: 'org-2' },
        { fromScope: 'org-3', roleId: 'editor', subjectId: 'bob', toScope: 'org-4' },
      ]),
    ).rejects.toMatchObject({
      cause: refusal,
      meta: {
        reason: 'unsettled',
        unsettled: [{ fromScope: 'org-3', roleId: 'editor', subjectId: 'bob', toScope: 'org-4' }],
      },
    })
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'editor', scope: 'org-2' }])
    expect(events).toMatchObject([
      { fromScope: 'org-1', subjectId: 'alice', toScope: 'org-2', type: 'role.scope-changed' },
      { scope: 'org-4', subjectId: 'bob', type: 'role.assigned' },
    ])
    expect(events).toHaveLength(2)
  })
})

// After a failure, writing a missing grant again could put a plain grant back before the ban beside it. Only a role
// that grants nothing itself, as a ban, is written again; any other grant is read, and the error lists every move not
// done. A ban left missing was lost while the error said only that the move was not done.
describe('moveRoleScopes after a removal fails', () => {
  it('writes again only a missing ban, and lists as unsettled a plain grant whose new grant is missing', async () => {
    const { store } = blindTo((scope) => scope.replace('_', '-'))
    await holding(store, ['banned', 'org-1'])
    await IamMemoryAdapter.prototype.assignRole.call(store, 'carol', 'editor', 'org-5')
    await IamMemoryAdapter.prototype.assignRole.call(store, 'bob', 'editor', 'org-3')
    const written: string[] = []
    const assign = store.assignRole.bind(store)
    const revoke = store.revokeRole.bind(store)
    const refusal = fail('IAM_SCOPE_INVALID', { adapter: 'blind', reason: 'empty' })
    store.assignRole = async (id, roleId, scope, opts) => {
      written.push(`+${id}:${roleId}@${scope}`)
      await assign(id, roleId, scope, opts)
    }
    store.revokeRole = async (id, roleId, scope) => {
      written.push(`-${id}:${roleId}@${scope}`)
      if (id === 'bob') throw refusal
      await revoke(id, roleId, scope)
    }
    const { engine } = engineOver(store)

    // Inside a transaction, as the case-alike scopes of alice's move are refused outside one.
    const failed = engine.withTransaction(store).admin.moveRoleScopes([
      { fromScope: 'org-1', roleId: 'banned', subjectId: 'alice', toScope: 'org_1' },
      { fromScope: 'org-5', roleId: 'editor', subjectId: 'carol', toScope: 'org_5' },
      { fromScope: 'org-3', roleId: 'editor', subjectId: 'bob', toScope: 'org-4' },
    ])

    await expect(failed).rejects.toMatchObject({
      cause: refusal,
      meta: {
        reason: 'unsettled',
        unsettled: [
          { fromScope: 'org-5', roleId: 'editor', subjectId: 'carol', toScope: 'org_5' },
          { fromScope: 'org-3', roleId: 'editor', subjectId: 'bob', toScope: 'org-4' },
        ],
      },
    })
    expect(written).toEqual([
      '+alice:banned@org_1',
      '+carol:editor@org_5',
      '+bob:editor@org-4',
      '-alice:banned@org-1',
      '-carol:editor@org-5',
      '-bob:editor@org-3',
      '+alice:banned@org_1',
    ])
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ role: 'banned', scope: 'org_1' }])
    expect(await store.getSubjectScopedRoles('carol')).toEqual([])
  })
})

// A role with no permissions still grants where a policy allows by it, by its targets or a condition on the subject's
// roles, so putting it back after a failure could widen access. It is put back only where no stored policy or role can
// allow by it; otherwise, and where the policies or roles cannot be read, it is left out and reported unsettled.
describe('moveRoleScopes after a removal fails, of a role that grants nothing itself', () => {
  const allowBy = (extra: Partial<AccessControl.IPolicy>, conditions: AccessControl.IConditionGroup) => ({
    algorithm: 'allow-overrides' as const,
    id: 'p-allow',
    name: 'p-allow',
    rules: [{ actions: ['edit'], conditions, effect: 'allow' as const, id: 'r', priority: 10, resources: ['post'] }],
    ...extra,
  })
  const ANY_ACTION: AccessControl.IConditionGroup = { all: [{ field: 'action', operator: 'eq', value: 'edit' }] }
  const MOVES = [
    { fromScope: 'org-1', roleId: 'banned', subjectId: 'alice', toScope: 'org_1' },
    { fromScope: 'org-3', roleId: 'editor', subjectId: 'bob', toScope: 'org-4' },
  ]

  /** Moves alice's role and bob's editor on a store that takes `org_1` for `org-1`, where bob's removal is refused. */
  async function lostRole(prepare: (store: WindowedStore) => Promise<void> | void) {
    const { store } = blindTo((scope) => scope.replace('_', '-'))
    await holding(store, ['banned', 'org-1'])
    await IamMemoryAdapter.prototype.assignRole.call(store, 'bob', 'editor', 'org-3')
    await prepare(store)
    const written: string[] = []
    const assign = store.assignRole.bind(store)
    const revoke = store.revokeRole.bind(store)
    store.assignRole = async (id, roleId, scope, opts) => {
      written.push(`+${id}:${roleId}@${scope}`)
      await assign(id, roleId, scope, opts)
    }
    store.revokeRole = async (id, roleId, scope) => {
      written.push(`-${id}:${roleId}@${scope}`)
      if (id === 'bob') throw fail('IAM_SCOPE_INVALID', { adapter: 'blind', reason: 'empty' })
      await revoke(id, roleId, scope)
    }
    const { engine } = engineOver(store)
    const error = await engine
      .withTransaction(store)
      .admin.moveRoleScopes(MOVES)
      .catch((err: unknown) => err)
    return { error, held: await store.getSubjectScopedRoles('alice'), written }
  }
  const notPutBack = {
    error: { meta: { reason: 'unsettled', unsettled: MOVES } },
    held: [],
    written: ['+alice:banned@org_1', '+bob:editor@org-4', '-alice:banned@org-1', '-bob:editor@org-3'],
  }

  it("leaves it out where an allow rule reads the subject's roles", async () => {
    const outcome = await lostRole((store) =>
      store.savePolicy(allowBy({}, { all: [{ field: 'subject.roles', operator: 'contains', value: 'banned' }] })),
    )
    expect(outcome).toMatchObject(notPutBack)
  })

  it('leaves it out where a policy that allows names it in its targets', async () => {
    const outcome = await lostRole((store) => store.savePolicy(allowBy({ targets: { roles: ['BANNED'] } }, ANY_ACTION)))
    expect(outcome).toMatchObject(notPutBack)
  })

  it('leaves it out where a deny holds only while the subject lacks it', async () => {
    const outcome = await lostRole((store) =>
      store.savePolicy({
        ...allowBy({}, { none: [{ field: 'subject.roles', operator: 'contains', value: 'banned' }] }),
        rules: [
          {
            actions: ['edit'],
            conditions: { none: [{ field: 'subject.roles', operator: 'contains', value: 'banned' }] },
            effect: 'deny',
            id: 'r',
            priority: 10,
            resources: ['post'],
          },
        ],
      }),
    )
    expect(outcome).toMatchObject(notPutBack)
  })

  it("leaves it out where a role grants on a condition that reads the subject's roles", async () => {
    const outcome = await lostRole((store) =>
      store.saveRole({
        id: 'beta',
        name: 'beta',
        permissions: [
          {
            action: 'edit',
            conditions: { all: [{ field: 'subject.roles', operator: 'contains', value: 'banned' }] },
            resource: 'post',
          },
        ],
      }),
    )
    expect(outcome).toMatchObject(notPutBack)
  })

  it('leaves it out where the policies cannot be read', async () => {
    const outcome = await lostRole((store) => {
      store.listPolicies = async () => {
        throw new Error('connection reset')
      }
    })
    expect(outcome).toMatchObject(notPutBack)
  })

  it('CONTROL: puts it back where only a deny names it', async () => {
    const outcome = await lostRole((store) =>
      store.savePolicy({
        ...allowBy({ targets: { roles: ['banned'] } }, ANY_ACTION),
        id: 'p-deny',
        rules: [
          {
            actions: ['edit'],
            conditions: { all: [{ field: 'subject.roles', operator: 'contains', value: 'banned' }] },
            effect: 'deny',
            id: 'r',
            priority: 10,
            resources: ['post'],
          },
        ],
      }),
    )
    expect(outcome).toMatchObject({
      error: { meta: { reason: 'unsettled', unsettled: [MOVES[1]] } },
      held: [{ role: 'banned', scope: 'org_1' }],
      written: [...notPutBack.written, '+alice:banned@org_1'],
    })
  })
})

// A batch whose add failed part-way left the adds before it written, a grant at both scopes with no event.
describe('moveRoleScopes when an add fails part-way', () => {
  const rows = [
    { fromScope: 'org-1', roleId: 'editor', subjectId: 'alice', toScope: 'org-2' },
    { fromScope: 'org-1', roleId: 'banned', subjectId: 'carol', toScope: 'org-2' },
    { fromScope: 'org-3', roleId: 'editor', subjectId: 'bob', toScope: 'org-4' },
  ]
  async function seeded() {
    const store = new WindowedStore({ policies: [BAN], roles: [EDITOR, BANNED] })
    await holding(store, ['editor', 'org-1'])
    await IamMemoryAdapter.prototype.assignRole.call(store, 'carol', 'banned', 'org-1')
    await IamMemoryAdapter.prototype.assignRole.call(store, 'bob', 'editor', 'org-3')
    const written: string[] = []
    const assign = store.assignRole.bind(store)
    const revoke = store.revokeRole.bind(store)
    store.assignRole = async (id, roleId, scope, opts) => {
      written.push(`+${id}:${roleId}@${scope}`)
      await assign(id, roleId, scope, opts)
    }
    store.revokeRole = async (id, roleId, scope) => {
      written.push(`-${id}:${roleId}@${scope}`)
      await revoke(id, roleId, scope)
    }
    return { store, written }
  }
  const everyGrant = async (store: WindowedStore) => [
    ...(await store.getSubjectScopedRoles('alice')).map((r) => `alice:${r.role}@${r.scope}`),
    ...(await store.getSubjectScopedRoles('carol')).map((r) => `carol:${r.role}@${r.scope}`),
    ...(await store.getSubjectScopedRoles('bob')).map((r) => `bob:${r.role}@${r.scope}`),
  ]

  it('takes back the adds written before a refused one, revokes no old grant, and says the batch is restored', async () => {
    const { store, written } = await seeded()
    store.failAssign = (scope) => (scope === 'org-4' ? 'refuse' : 'none')
    const { engine, events } = engineOver(store)

    await expect(engine.admin.moveRoleScopes(rows)).rejects.toMatchObject({
      cause: { code: 'IAM_SCOPE_INVALID' },
      code: 'IAM_ENGINE_SCOPE_MOVE_FAILED',
      meta: { reason: 'restored' },
    })
    expect(written).toEqual([
      '+alice:editor@org-2',
      '+carol:banned@org-2',
      '+bob:editor@org-4',
      '-carol:banned@org-2',
      '-alice:editor@org-2',
    ])
    expect(await everyGrant(store)).toEqual(['alice:editor@org-1', 'carol:banned@org-1', 'bob:editor@org-3'])
    expect(events).toEqual([])
  })

  it('says the batch is unsettled when an add may have landed, and still takes back the ones before it', async () => {
    const { store } = await seeded()
    store.failAssign = (scope) => (scope === 'org-4' ? 'throw' : 'none')
    const { engine } = engineOver(store)

    await expect(engine.admin.moveRoleScopes(rows)).rejects.toMatchObject({ meta: { reason: 'unsettled' } })
    expect(await everyGrant(store)).toEqual(['alice:editor@org-1', 'carol:banned@org-1', 'bob:editor@org-3'])
  })

  it('says the batch is unsettled when a take-back fails, and the events name the add it kept', async () => {
    const { store } = await seeded()
    store.failAssign = (scope) => (scope === 'org-4' ? 'refuse' : 'none')
    const revoke = store.revokeRole.bind(store)
    store.revokeRole = async (id, roleId, scope) => {
      if (roleId === 'banned') throw new Error('store down')
      await revoke(id, roleId, scope)
    }
    const { engine, events } = engineOver(store)

    await expect(engine.admin.moveRoleScopes(rows)).rejects.toMatchObject({ meta: { reason: 'unsettled' } })
    expect(await everyGrant(store)).toEqual([
      'alice:editor@org-1',
      'carol:banned@org-1',
      'carol:banned@org-2',
      'bob:editor@org-3',
    ])
    expect(events).toMatchObject([{ roleId: 'banned', scope: 'org-2', subjectId: 'carol', type: 'role.assigned' }])
  })

  it('does not take back a grant the subject held at its new scope before the batch', async () => {
    const { store } = await seeded()
    await IamMemoryAdapter.prototype.assignRole.call(store, 'carol', 'banned', 'org-2')
    store.failAssign = (scope) => (scope === 'org-4' ? 'refuse' : 'none')
    const { engine } = engineOver(store)

    await expect(engine.admin.moveRoleScopes(rows)).rejects.toMatchObject({ meta: { reason: 'restored' } })
    expect(await everyGrant(store)).toEqual([
      'alice:editor@org-1',
      'carol:banned@org-1',
      'carol:banned@org-2',
      'bob:editor@org-3',
    ])
  })
})
