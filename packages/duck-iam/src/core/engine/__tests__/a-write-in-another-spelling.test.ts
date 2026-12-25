import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl, IamAdapter, IamPrimitives } from '../../types'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

// SECURITY: a store whose id columns ignore case, as Prisma on such a column or Drizzle on MySQL before the migration,
// removes `alice`'s grant for a revoke typed `ALICE`. The engine cleared the cache for `ALICE` alone, here and on its
// peers, so the allow cached for `alice` lasted until `cacheTTL` ended. A grant can end access too, of a role a deny
// targets, and so can attributes. A role written as `STAFF` likewise rewrote `staff` and left every subject cached with
// what it inherited. Each such write now clears every cached subject.

const POST = { attributes: {}, id: 'p1', type: 'post' }
const EDITOR: AccessControl.IRole = { id: 'editor', name: 'E', permissions: [{ action: 'edit', resource: 'post' }] }
const STAFF: AccessControl.IRole = { id: 'staff', inherits: ['editor'], name: 'S', permissions: [] }
const BANNED: AccessControl.IRole = { id: 'banned', name: 'B', permissions: [] }
/** A policy whose one rule decides an edit by one field. With no rule matching, it denies. */
const policy = (
  id: string,
  effect: AccessControl.Effect,
  targets: AccessControl.IPolicy['targets'],
  field: string,
  value: IamPrimitives.AttributeValue,
): AccessControl.IPolicy => ({
  algorithm: 'deny-overrides',
  description: '',
  id,
  name: id,
  rules: [
    {
      actions: ['edit'],
      conditions: { all: [{ field, operator: 'eq', value }] },
      effect,
      id: `${id}-r`,
      priority: 100,
      resources: ['post'],
    },
  ],
  ...(targets && { targets }),
  version: 1,
})
/** Denies an edit to a holder of `banned`. */
const BAN = policy('p-ban', 'deny', { roles: ['banned'] }, 'action', 'edit')
/** Allows an edit only while the subject's `active` attribute is `true`. */
const ACTIVE = policy('p-active', 'allow', undefined, 'subject.attributes.active', true)

/** A memory adapter that reads and writes every subject and role id in lower case, as a column that ignores case. */
function folding(
  seed: ConstructorParameters<typeof IamMemoryAdapter>[0],
  opts: { beforeAssign?: () => Promise<unknown>; noScopeUpdate?: boolean } = {},
): IamAdapter.IAdapter {
  const inner = new IamMemoryAdapter(seed)
  const fold = (value: unknown): unknown => (typeof value === 'string' ? value.toLowerCase() : value)
  const foldRow = (row: unknown): unknown => {
    if (typeof row !== 'object' || row === null) return row
    const r = row as Record<string, unknown>
    return { ...r, id: fold(r.id), ...(Array.isArray(r.inherits) && { inherits: r.inherits.map(fold) }) }
  }
  const byFirstIds = new Set([
    'assignRole',
    'revokeRole',
    'getSubjectRoles',
    'getSubjectScopedRoles',
    'getSubjectAttributes',
    'setSubjectAttributes',
    'updateAssignmentScope',
    'getRole',
    'deleteRole',
  ])
  return new Proxy(inner, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver)
      if (typeof value !== 'function' || typeof prop !== 'string') return value
      if (prop === 'saveRole')
        return (row: unknown, ...rest: unknown[]) => Reflect.apply(value, inner, [foldRow(row), ...rest])
      if (prop === 'revokeRoleMany' || prop === 'assignRoleMany') return undefined
      if (prop === 'updateAssignmentScope' && opts.noScopeUpdate) return undefined
      if (!byFirstIds.has(prop)) return value.bind(inner)
      return async (...args: unknown[]) => {
        const folded = [...args]
        folded[0] = fold(folded[0])
        if (prop === 'assignRole' || prop === 'revokeRole' || prop === 'updateAssignmentScope')
          folded[1] = fold(folded[1])
        // A check that runs while the write is under way, as another request's would.
        if (prop === 'assignRole') await opts.beforeAssign?.()
        return Reflect.apply(value, inner, folded)
      }
    },
  })
}

function bus(): { invalidator: () => IamEngineTypes.IInvalidator; published: IamEngineTypes.IInvalidateEvent[] } {
  const handlers: ((event: IamEngineTypes.IInvalidateEvent) => void)[] = []
  const published: IamEngineTypes.IInvalidateEvent[] = []
  return {
    invalidator: () => ({
      publish: (event) => {
        published.push(event)
        for (const handler of handlers) handler(event)
      },
      subscribe: (handler) => {
        handlers.push(handler)
        return () => {}
      },
    }),
    published,
  }
}

/** An engine that writes, and a peer that only reads, over one folding store and one bus. */
function fleet(seed: ConstructorParameters<typeof IamMemoryAdapter>[0], opts: Parameters<typeof folding>[1] = {}) {
  const adapter = folding(seed, opts)
  const { invalidator, published } = bus()
  const config = { adapter, cacheTTL: 600, mode: 'production' as const }
  const writer = new IamEngine({ ...config, invalidator: invalidator() })
  const peer = new IamEngine({ ...config, invalidator: invalidator() })
  const both = async (subjectId = 'alice') => ({
    peer: await peer.can(subjectId, 'edit', POST),
    writer: await writer.can(subjectId, 'edit', POST),
  })
  return { both, peer, published, writer }
}

type Writer = IamEngine['admin']

describe.each([
  ['revokeRole', (a: Writer) => a.revokeRole('ALICE', 'editor')],
  ['revokeRoles', (a: Writer) => a.revokeRoles([{ roleId: 'editor', subjectId: 'ALICE' }])],
] as const)('%s typed in another spelling of the subject id', (_name, write) => {
  it('ends the allow cached for the stored spelling, here and on a peer', async () => {
    const { both, writer } = fleet({ assignments: { alice: ['editor'] }, roles: [EDITOR] })
    expect(await both()).toEqual({ peer: true, writer: true })
    await write(writer.admin)
    expect(await both()).toEqual({ peer: false, writer: false })
  })
})

describe.each([
  ['moveRoleScopes', (a: Writer) => a.moveRoleScopes([{ roleId: 'editor', subjectId: 'ALICE', toScope: 'org-2' }])],
  ['updateAssignmentScope', (a: Writer) => a.updateAssignmentScope('ALICE', 'editor', undefined, 'org-2')],
] as const)('%s typed in another spelling of the subject id', (_name, write) => {
  it('ends the unscoped allow cached for the stored spelling, here and on a peer', async () => {
    const { both, writer } = fleet({ assignments: { alice: ['editor'] }, roles: [EDITOR] })
    expect(await both()).toEqual({ peer: true, writer: true })
    await write(writer.admin)
    expect(await both()).toEqual({ peer: false, writer: false })
  })
})

describe.each([
  ['assignRole', (a: Writer) => a.assignRole('ALICE', 'banned')],
  ['assignRoles', (a: Writer) => a.assignRoles([{ roleId: 'banned', subjectId: 'ALICE' }])],
] as const)('%s typed in another spelling of the subject id', (_name, write) => {
  it('ends the allow cached for the stored spelling when a deny targets the role, here and on a peer', async () => {
    const { both, writer } = fleet({ assignments: { alice: ['editor'] }, policies: [BAN], roles: [EDITOR, BANNED] })
    expect(await both()).toEqual({ peer: true, writer: true })
    await write(writer.admin)
    expect(await both()).toEqual({ peer: false, writer: false })
  })

  it('tells the peers to drop every cached subject', async () => {
    const { published, writer } = fleet({ assignments: { alice: ['editor'] }, roles: [EDITOR, BANNED] })
    await write(writer.admin)
    expect(published).toEqual([{ kind: 'roles' }])
  })
})

describe('setAttributes typed in another spelling of the subject id', () => {
  it('ends the allow cached for the stored spelling when a policy reads the attribute, here and on a peer', async () => {
    const { both, writer } = fleet({
      assignments: { alice: ['editor'] },
      attributes: { alice: { active: true } },
      policies: [ACTIVE],
      roles: [EDITOR],
    })
    expect(await both()).toEqual({ peer: true, writer: true })
    await writer.admin.setAttributes('ALICE', { active: false })
    expect(await both()).toEqual({ peer: false, writer: false })
  })
})

describe('a scope move in another spelling, on a store with no updateAssignmentScope', () => {
  // The engine revokes, then grants. A check between the two caches the subject with neither grant, and the grant must
  // clear it again.
  it('ends what a check cached between the revoke and the grant, here and on a peer', async () => {
    let between: () => Promise<unknown> = async () => {}
    const { both, writer } = fleet(
      { assignments: { alice: ['editor'] }, policies: [BAN], roles: [EDITOR, BANNED] },
      { beforeAssign: () => between(), noScopeUpdate: true },
    )
    await writer.admin.assignRole('alice', 'banned', 'org-1')
    expect(await both()).toEqual({ peer: true, writer: true })
    between = async () => expect(await both()).toEqual({ peer: true, writer: true })
    await writer.admin.moveRoleScopes([{ fromScope: 'org-1', roleId: 'banned', subjectId: 'ALICE' }])
    between = async () => {}
    expect(await both()).toEqual({ peer: false, writer: false })
  })
})

describe.each([
  ['saveRole', (a: Writer) => a.saveRole({ ...STAFF, id: 'STAFF', inherits: [] })],
  ['deleteRole', (a: Writer) => a.deleteRole('STAFF')],
] as const)('%s typed in another spelling of the role id', (_name, write) => {
  it('ends what a cached subject inherited through the stored spelling, here and on a peer', async () => {
    const { both, writer } = fleet({ assignments: { alice: ['staff'] }, roles: [EDITOR, STAFF] })
    expect(await both()).toEqual({ peer: true, writer: true })
    await write(writer.admin)
    expect(await both()).toEqual({ peer: false, writer: false })
  })

  it('ends what a cached subject inherited at a scope through the stored spelling, here and on a peer', async () => {
    const { writer, peer } = fleet({ roles: [EDITOR, STAFF] })
    await writer.admin.assignRole('alice', 'staff', 'org-1')
    const at = async () => ({
      peer: await peer.can('alice', 'edit', POST, undefined, 'org-1'),
      writer: await writer.can('alice', 'edit', POST, undefined, 'org-1'),
    })
    expect(await at()).toEqual({ peer: true, writer: true })
    await write(writer.admin)
    expect(await at()).toEqual({ peer: false, writer: false })
  })

  it('ends the inherited role getEffectiveRoles() names, here and on a peer', async () => {
    const { writer, peer } = fleet({ assignments: { alice: ['staff'] }, roles: [EDITOR, STAFF] })
    const roles = async () => ({
      peer: await peer.getEffectiveRoles('alice'),
      writer: await writer.getEffectiveRoles('alice'),
    })
    expect(await roles()).toEqual({ peer: ['staff', 'editor'], writer: ['staff', 'editor'] })
    await write(writer.admin)
    const after = await roles()
    expect([after.peer.includes('editor'), after.writer.includes('editor')]).toEqual([false, false])
  })

  it('tells the peers to drop every cached subject', async () => {
    const { published, writer } = fleet({ assignments: { alice: ['staff'] }, roles: [EDITOR, STAFF] })
    await write(writer.admin)
    expect(published).toEqual([{ kind: 'roles' }])
  })
})

describe('what a write in another spelling tells the other engines', () => {
  it('a revoke publishes the event every version answers by dropping every cached subject', async () => {
    const { published, writer } = fleet({ assignments: { alice: ['editor'] }, roles: [EDITOR] })
    await writer.admin.revokeRole('ALICE', 'editor')
    expect(published).toEqual([{ kind: 'roles' }])
  })

  it('a grant to the stored spelling itself publishes the same event', async () => {
    const { published, writer } = fleet({ assignments: { alice: ['editor'] }, roles: [EDITOR, STAFF] })
    await writer.admin.assignRole('alice', 'staff')
    expect(published).toEqual([{ kind: 'roles' }])
  })
})
