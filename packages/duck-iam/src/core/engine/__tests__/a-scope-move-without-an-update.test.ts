import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { fail } from '../../errors'
import type { AccessControl, IamAdapter, IamPrimitives } from '../../types'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

// An adapter with no `updateAssignmentScope` has its scope moves done by the engine, as a revoke and then a grant.
// That move dropped a grant's time window and attributes, took a role list answered as text for one that holds the
// role, and lost the grant with no event when the grant half failed. A move must never leave a subject with access
// it did not have.

const EDITOR: AccessControl.IRole = { id: 'editor', name: 'E', permissions: [{ action: 'edit', resource: 'post' }] }
const HOUR = 3_600_000

const key = (subjectId: string, roleId: string, scope?: string): string => `${subjectId}|${roleId}|${scope ?? ''}`

/** A store of its own that keeps grant windows and attributes, and has no in-place scope update. */
class WindowedStore extends IamMemoryAdapter {
  readonly extras = new Map<string, IamAdapter.IAssignOptions>()
  /** `'refuse'` throws a coded refusal, which wrote nothing; `'throw'` a lost connection, which may yet land. */
  failAssign: (scope?: string) => 'none' | 'refuse' | 'throw' = () => 'none'

  constructor() {
    super({ roles: [EDITOR] })
    Object.defineProperty(this, 'updateAssignmentScope', { value: undefined })
  }

  private live(subjectId: string, roleId: string, scope?: string): boolean {
    const extra = this.extras.get(key(subjectId, roleId, scope))
    const now = Date.now()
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
    const now = Date.now()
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
    (e: IamEngine, from?: string, to?: string) =>
      e.admin.moveRoleScopes([{ fromScope: from, roleId: 'editor', subjectId: 'alice', toScope: to }]),
  ],
  [
    'updateAssignmentScope',
    (e: IamEngine, from?: string, to?: string) => e.admin.updateAssignmentScope('alice', 'editor', from, to),
  ],
] as const

describe.each(moves)('%s, done as a revoke and a grant', (_name, move) => {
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

  it('puts the grant back when the grant half is refused, then throws and says so in the events', async () => {
    const store = new WindowedStore()
    const { engine, events } = engineOver(store)
    const attributes: IamPrimitives.Attributes = { department: 'sales' }
    await engine.admin.assignRole('alice', 'editor', 'org-1', { attributes })
    events.length = 0
    store.failAssign = (scope) => (scope === 'org-2' ? 'refuse' : 'none')

    const failed = move(engine, 'org-1', 'org-2')

    await expect(failed).rejects.toMatchObject({
      cause: { code: 'IAM_SCOPE_INVALID' },
      code: 'IAM_ENGINE_SCOPE_MOVE_FAILED',
      meta: { reason: 'restored' },
    })
    expect(await store.getSubjectScopedRoles('alice')).toEqual([{ attributes, role: 'editor', scope: 'org-1' }])
    expect(events).toMatchObject([
      { roleId: 'editor', scope: 'org-1', subjectId: 'alice', type: 'role.revoked' },
      { roleId: 'editor', scope: 'org-1', subjectId: 'alice', type: 'role.assigned' },
    ])
    expect(await engine.can('alice', 'edit', { attributes: {}, type: 'post' }, undefined, 'org-1')).toBe(true)
  })

  // A grant that failed with no refusal may still land, and putting the old one back too would leave both.
  it('puts nothing back when the grant half may still land, and says the move is unsettled', async () => {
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
    expect(await store.getSubjectScopedRoles('alice')).toEqual([])
    expect(events).toMatchObject([{ roleId: 'editor', scope: 'org-1', subjectId: 'alice', type: 'role.revoked' }])
    expect(events).toHaveLength(1)
    expect(await engine.can('alice', 'edit', { attributes: {}, type: 'post' }, undefined, 'org-1')).toBe(false)
  })

  it('throws and reports the grant lost when putting it back fails too', async () => {
    const store = new WindowedStore()
    const { engine, events } = engineOver(store)
    await engine.admin.assignRole('alice', 'editor', 'org-1')
    events.length = 0
    store.failAssign = (scope) => (scope === 'org-2' ? 'refuse' : 'throw')

    await expect(move(engine, 'org-1', 'org-2')).rejects.toMatchObject({
      code: 'IAM_ENGINE_SCOPE_MOVE_FAILED',
      meta: { reason: 'lost' },
    })
    expect(await store.getSubjectScopedRoles('alice')).toEqual([])
    expect(events).toMatchObject([{ roleId: 'editor', scope: 'org-1', subjectId: 'alice', type: 'role.revoked' }])
    expect(await engine.can('alice', 'edit', { attributes: {}, type: 'post' }, undefined, 'org-1')).toBe(false)
  })
})
