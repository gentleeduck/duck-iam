import { beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { iamUnknownRoleError } from '../../../shared/assignment-target'
import type { AccessControl, IamAdapter } from '../../types'
import { IamEngine } from '../engine'

/** Memory adapter with `withClient`; the copy shares the original's Maps, like a transaction over the same rows. */
function bindable(adapter: IamMemoryAdapter): IamMemoryAdapter {
  const copy: IamMemoryAdapter = Object.assign(Object.create(Object.getPrototypeOf(adapter)), adapter)
  return Object.assign(copy, { withClient: () => bindable(adapter) })
}

/** `assignRole` refuses unknown role ids, so the adapters below hold the roles these cases grant. */
const GRANTABLE = [
  { id: 'admin', name: 'Admin', permissions: [] },
  { id: 'editor', name: 'Editor', permissions: [] },
]

describe('IAdmin batch writes', () => {
  let engine: IamEngine

  beforeEach(() => {
    engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: GRANTABLE }) })
  })

  it('assignRoles applies every triple and reports one outcome each', async () => {
    const result = await engine.admin.assignRoles([
      { roleId: 'admin', subjectId: 'u1' },
      { roleId: 'editor', scope: 'org-1', subjectId: 'u2' },
    ])

    expect(result.outcomes).toHaveLength(2)
    expect(result.applied).toBe(2)
    expect(result.outcomes.every((o) => o.ok)).toBe(true)
    expect(await engine.getEffectiveRoles('u1')).toContain('admin')
    expect(await engine.getEffectiveRoles('u2', 'org-1')).toContain('editor')
  })

  it('revokeRoles removes every triple', async () => {
    await engine.admin.assignRoles([
      { roleId: 'admin', subjectId: 'u1' },
      { roleId: 'admin', subjectId: 'u2' },
    ])

    const result = await engine.admin.revokeRoles([
      { roleId: 'admin', subjectId: 'u1' },
      { roleId: 'admin', subjectId: 'u2' },
    ])

    expect(result.applied).toBe(2)
    expect(await engine.getEffectiveRoles('u1')).not.toContain('admin')
    expect(await engine.getEffectiveRoles('u2')).not.toContain('admin')
  })

  it('validates every row before writing any of them', async () => {
    await expect(
      engine.admin.assignRoles([
        { roleId: 'admin', subjectId: 'u1' },
        { roleId: 'admin', subjectId: '' },
      ]),
    ).rejects.toThrow()

    // The valid row must not land, or retrying the fixed batch double-applies it.
    expect(await engine.getEffectiveRoles('u1')).not.toContain('admin')
  })

  // The memory adapter declares it keeps no window, and refuses one at its write, after the rows before it landed.
  it('refuses a window before writing any row, on an adapter that says it keeps none', async () => {
    const adapter = new IamMemoryAdapter({ roles: GRANTABLE })
    const write = vi.spyOn(adapter, 'assignRole')
    const refused = await new IamEngine({ adapter }).admin
      .assignRoles([
        { roleId: 'admin', subjectId: 'u1' },
        { opts: { expiresAt: new Date(Date.now() + 60_000) }, roleId: 'editor', subjectId: 'u2' },
      ])
      .then(
        () => undefined,
        (e: unknown) => e,
      )
    expect(refused).toMatchObject({
      code: 'IAM_ASSIGN_OPTIONS_UNSUPPORTED',
      meta: { adapter: 'engine', fields: ['expiresAt'] },
    })
    expect(write).not.toHaveBeenCalled()
  })

  it('asks for each role of the batch once, before the first write', async () => {
    const adapter = new IamMemoryAdapter({ roles: GRANTABLE })
    const asked = vi.spyOn(adapter, 'getRole')
    await new IamEngine({ adapter }).admin.assignRoles([
      { roleId: 'admin', subjectId: 'u1' },
      { roleId: 'admin', subjectId: 'u2' },
      { roleId: 'editor', subjectId: 'u3' },
    ])
    expect(asked.mock.calls.map(([id]) => id)).toEqual(['admin', 'editor'])
  })

  it('invalidateSubjects invalidates each distinct id once', () => {
    const spy = vi.spyOn(engine.cache, 'invalidateSubject')

    engine.admin.invalidateSubjects(['u1', 'u2', 'u1'])

    expect(spy).toHaveBeenCalledTimes(2)
  })

  it('leaves changed off when the adapter has no set-based write', async () => {
    // No `assignRoleMany` here, so the facade loops `assignRole`, which returns void: nothing to report.
    const result = await engine.admin.assignRoles([{ roleId: 'admin', subjectId: 'u1' }])
    const revoked = await engine.admin.revokeRoles([{ roleId: 'admin', subjectId: 'u1' }])

    expect(result.outcomes[0]).toEqual({ ok: true, row: { roleId: 'admin', subjectId: 'u1' }, value: {} })
    expect(revoked.outcomes[0]).toEqual({ ok: true, row: { roleId: 'admin', subjectId: 'u1' }, value: {} })
    expect(result.applied).toBe(1)
  })

  it('reports changed per row when the adapter names the rows it moved', async () => {
    const adapter = new IamMemoryAdapter({ roles: GRANTABLE })
    // Answers like a `RETURNING` clause: only the indices of triples not already granted.
    const answering = Object.assign(adapter, {
      async assignRoleMany(rows: readonly IamAdapter.IAssignRow<string, string>[]) {
        const fresh: number[] = []
        for (const [i, r] of rows.entries()) {
          if (!(await adapter.getSubjectRoles(r.subjectId)).includes(r.roleId)) fresh.push(i)
          await adapter.assignRole(r.subjectId, r.roleId, r.scope)
        }
        return fresh
      },
    })
    const e = new IamEngine({ adapter: answering })

    await e.admin.assignRoles([{ roleId: 'admin', subjectId: 'u1' }])
    const again = await e.admin.assignRoles([
      { roleId: 'admin', subjectId: 'u1' },
      { roleId: 'editor', subjectId: 'u1' },
    ])

    expect(again.applied).toBe(2)
    expect(again.outcomes.map((o) => (o.ok ? o.value.changed : null))).toEqual([false, true])
    // The row travels with its outcome, so callers never parse an id back into a triple.
    expect(again.outcomes.map((o) => o.row.roleId)).toEqual(['admin', 'editor'])
  })

  it.each(['assignRoles', 'revokeRoles', 'moveRoleScopes'] as const)(
    '%s over an empty list is a no-op',
    async (name) => {
      const spy = vi.spyOn(engine.cache, 'invalidateSubject')
      const result = await engine.admin[name]([])

      expect(result).toEqual({ applied: 0, outcomes: [] })
      expect(spy).not.toHaveBeenCalled()
    },
  )

  // Read as held, a move of a grant nobody has would create one.
  it('a scope move writes nothing when the adapter cannot say who holds what', async () => {
    const full = new IamMemoryAdapter({ roles: GRANTABLE })
    await full.assignRole('u1', 'admin', 'org-1')
    const adapter: IamMemoryAdapter = Object.assign(Object.create(full), {
      getSubjectScopedRoles: undefined,
      updateAssignmentScope: undefined,
    })
    const move = { fromScope: 'org-1', roleId: 'admin', subjectId: 'u1', toScope: 'org-2' }
    // Refused outright: a grant it wrote into a scope, it could not read back.
    await expect(new IamEngine({ adapter }).admin.moveRoleScopes([move])).rejects.toThrow(
      'IAM_ASSIGN_OPTIONS_UNSUPPORTED',
    )
    expect(await full.getSubjectScopedRoles('u1')).toEqual([{ role: 'admin', scope: 'org-1' }])
  })

  // An adapter that cannot move a grant has it revoked and assigned again, so it must be one the subject holds.
  it.each([['in a scope', 'org-1']])(
    'without `updateAssignmentScope`, moves a grant %s only when it is held',
    async (_name, fromScope) => {
      const viewer = { id: 'viewer', name: 'Viewer', permissions: [] }
      const full = new IamMemoryAdapter({ roles: [viewer, ...GRANTABLE] })
      const adapter: IamMemoryAdapter = Object.assign(Object.create(full), { updateAssignmentScope: undefined })
      Object.assign(adapter, { withClient: () => adapter })
      // One of them stays, and of those that move one stands in the middle of the list and one at its end.
      for (const role of ['viewer', 'admin', 'editor']) await full.assignRole('u1', role, fromScope)
      // Two roles of one subject move only inside a transaction.
      const result = await new IamEngine({ adapter }).withTransaction({}).admin.moveRoleScopes([
        { fromScope, roleId: 'admin', subjectId: 'u1', toScope: 'org-2' },
        { fromScope, roleId: 'editor', subjectId: 'u1', toScope: 'org-2' },
        { fromScope, roleId: 'admin', subjectId: 'u2', toScope: 'org-2' },
      ])
      expect(result.applied).toBe(3)
      const held = async (id: string) => [
        ...(await full.getSubjectRoles(id)).map((role) => ({ role, scope: undefined })),
        ...(await full.getSubjectScopedRoles(id)),
      ]
      expect(await held('u1')).toEqual([
        { role: 'viewer', scope: fromScope },
        { role: 'admin', scope: 'org-2' },
        { role: 'editor', scope: 'org-2' },
      ])
      expect(await held('u2')).toEqual([])
    },
  )

  // A revoke with no scope would take the role at every scope, so a grant in no scope is not moved that way.
  it('without `updateAssignmentScope`, refuses to move a grant in no scope, and writes nothing', async () => {
    const full = new IamMemoryAdapter({ roles: [...GRANTABLE] })
    const adapter: IamMemoryAdapter = Object.assign(Object.create(full), { updateAssignmentScope: undefined })
    await full.assignRole('u1', 'admin')
    await full.assignRole('u1', 'admin', 'org-1')

    await expect(
      new IamEngine({ adapter }).admin.moveRoleScopes([{ roleId: 'admin', subjectId: 'u1', toScope: 'org-2' }]),
    ).rejects.toMatchObject({ code: 'IAM_ENGINE_SCOPE_MOVE_FAILED', meta: { reason: 'unscoped' } })
    expect(await full.getSubjectRoles('u1')).toEqual(['admin'])
    expect(await full.getSubjectScopedRoles('u1')).toEqual([{ role: 'admin', scope: 'org-1' }])
  })

  it.each([
    ['subjectId', { subjectId: '' }],
    ['roleId', { roleId: '' }],
    ['fromScope', { fromScope: '' }],
    ['toScope', { toScope: '*' }],
  ])('moveRoleScopes writes nothing when the %s of a later row is refused', async (_name, broken) => {
    await engine.admin.assignRole('u1', 'admin', 'org-1')
    const move = { fromScope: 'org-1', roleId: 'admin', subjectId: 'u1', toScope: 'org-2' }
    await expect(engine.admin.moveRoleScopes([move, { ...move, ...broken }])).rejects.toThrow()
    expect(await engine.getEffectiveRoles('u1', 'org-1')).toEqual(['admin'])
  })

  it('moveRoleScopes moves every row, reporting each applied', async () => {
    await engine.admin.assignRole('u1', 'admin', 'org-1')

    const result = await engine.admin.moveRoleScopes([
      { fromScope: 'org-1', roleId: 'admin', subjectId: 'u1', toScope: 'org-2' },
    ])

    expect(result.applied).toBe(1)
    expect(await engine.getEffectiveRoles('u1', 'org-2')).toContain('admin')
    expect(await engine.getEffectiveRoles('u1', 'org-1')).not.toContain('admin')
  })

  it('bound batch writes buffer their invalidations', async () => {
    const published: string[] = []
    const e = new IamEngine({
      adapter: bindable(new IamMemoryAdapter({ roles: GRANTABLE })),
      invalidator: { publish: (event) => void published.push(event.kind), subscribe: () => () => {} },
    })

    const perms = e.withTransaction({})
    await perms.admin.assignRoles([
      { roleId: 'admin', subjectId: 'u1' },
      { roleId: 'admin', subjectId: 'u2' },
    ])

    expect(published).toEqual([])
    // One entry for the batch: a grant drops every cached subject, as the store may hold the id in another spelling.
    expect(perms.pending.peek()).toEqual([{ kind: 'roles' }])

    await perms.pending.flush()
    expect(published).toEqual(['roles'])
  })
})

describe('IAdmin batch rows the engine cannot read as written', () => {
  const later = () => new Date(Date.now() + 60_000)
  const refusal = (p: Promise<unknown>) =>
    p.then(
      () => undefined,
      (e: unknown) => e,
    )

  // A row read from a grants table holds its window beside the triple, where no adapter reads it.
  it.each([
    ['startsAt', { startsAt: later() }],
    ['expiresAt', { expiresAt: later() }],
    ['attributes', { attributes: { tier: 'gold' } }],
  ])('refuses a grant row with %s beside the triple, before any write', async (key, extra) => {
    const adapter = new IamMemoryAdapter({ roles: GRANTABLE })
    const write = vi.spyOn(adapter, 'assignRole')
    const refused = await refusal(
      new IamEngine({ adapter }).admin.assignRoles([
        { roleId: 'admin', subjectId: 'u1' },
        { roleId: 'editor', subjectId: 'u2', ...extra } as never,
      ]),
    )
    expect(refused).toMatchObject({ code: 'IAM_VALIDATION_FAILED', meta: { kind: 'request' } })
    expect((refused as { meta: { issues: string[] } }).meta.issues[0]).toContain(`rows[1].${key}`)
    expect(write).not.toHaveBeenCalled()
  })

  // A misspelt window was dropped, so the grant never ended.
  it.each(['expireAt', 'expires_at', 'startAt'])('refuses the grant option %s, naming the nearest', async (key) => {
    const adapter = new IamMemoryAdapter({ roles: GRANTABLE })
    const write = vi.spyOn(adapter, 'assignRole')
    const engine = new IamEngine({ adapter })
    const batch = await refusal(
      engine.admin.assignRoles([
        { roleId: 'admin', subjectId: 'u1' },
        { opts: { [key]: later() } as never, roleId: 'editor', subjectId: 'u2' },
      ]),
    )
    const single = await refusal(engine.admin.assignRole('u2', 'editor', undefined, { [key]: later() } as never))
    for (const [refused, path] of [
      [batch, `rows[1].opts.${key}`],
      [single, `opts.${key}`],
    ] as const) {
      expect(refused).toMatchObject({ code: 'IAM_VALIDATION_FAILED', meta: { kind: 'request' } })
      const issue = (refused as { meta: { issues: string[] } }).meta.issues[0]
      expect(issue).toContain(`"${path}"`)
      expect(issue).toMatch(/nearest: (expiresAt|startsAt)/)
    }
    expect(write).not.toHaveBeenCalled()
    expect(await adapter.getSubjectRoles('u2')).toEqual([])
  })

  it.each([
    ['null', null],
    ['a string', 'u1'],
    ['a list', ['u1']],
  ])('refuses grant options that are %s', async (_name, opts) => {
    const adapter = new IamMemoryAdapter({ roles: GRANTABLE })
    const engine = new IamEngine({ adapter })
    await expect(engine.admin.assignRole('u1', 'admin', undefined, opts as never)).rejects.toMatchObject({
      code: 'IAM_VALIDATION_FAILED',
    })
    await expect(
      engine.admin.assignRoles([{ opts: opts as never, roleId: 'admin', subjectId: 'u1' }]),
    ).rejects.toMatchObject({ code: 'IAM_VALIDATION_FAILED' })
    expect(await adapter.getSubjectRoles('u1')).toEqual([])
  })

  it('takes every grant option it knows, and the row fields it knows', async () => {
    const adapter = new IamMemoryAdapter({ roles: GRANTABLE })
    const engine = new IamEngine({ adapter })
    await engine.admin.assignRoles([{ opts: { actor: 'ops' }, roleId: 'admin', scope: 'org-1', subjectId: 'u1' }])
    await engine.admin.assignRole('u1', 'editor', undefined, { actor: 'ops', attributes: undefined })
    expect(await adapter.getSubjectRoles('u1')).toEqual(['editor'])
    expect(await adapter.getSubjectScopedRoles('u1')).toEqual([{ role: 'admin', scope: 'org-1' }])
  })

  // A misspelt `toScope` read as none moved a scoped grant to no scope, where it holds everywhere.
  it('refuses a move row with a field it does not know, before any move', async () => {
    const adapter = new IamMemoryAdapter({ roles: GRANTABLE })
    await adapter.assignRole('u1', 'admin', 'org-1')
    await adapter.assignRole('u2', 'admin', 'org-1')
    const refused = await refusal(
      new IamEngine({ adapter }).admin.moveRoleScopes([
        { fromScope: 'org-1', roleId: 'admin', subjectId: 'u1', toScope: 'org-2' },
        { fromScope: 'org-1', roleId: 'admin', subjectId: 'u2', toscope: 'org-2' } as never,
      ]),
    )
    expect(refused).toMatchObject({ code: 'IAM_VALIDATION_FAILED', meta: { kind: 'request' } })
    expect((refused as { meta: { issues: string[] } }).meta.issues[0]).toMatch(/rows\[1\]\.toscope.*nearest: toScope/)
    expect(await adapter.getSubjectScopedRoles('u1')).toEqual([{ role: 'admin', scope: 'org-1' }])
    expect(await adapter.getSubjectRoles('u2')).toEqual([])
  })

  it.each(['assignRoles', 'revokeRoles', 'moveRoleScopes'] as const)(
    '%s refuses a row that is null or undefined with a coded error, before any write',
    async (name) => {
      const adapter = new IamMemoryAdapter({ roles: GRANTABLE })
      await adapter.assignRole('u1', 'admin', 'org-1')
      const engine = new IamEngine({ adapter })
      const first =
        name === 'moveRoleScopes'
          ? { fromScope: 'org-1', roleId: 'admin', subjectId: 'u1', toScope: 'org-2' }
          : { roleId: 'admin', scope: 'org-1', subjectId: 'u1' }
      for (const row of [null, undefined]) {
        await expect(engine.admin[name]([first, row] as never)).rejects.toMatchObject({
          code: 'IAM_ENGINE_PARAM_INVALID',
          meta: { name: 'rows[1]' },
        })
      }
      await expect(engine.admin[name]('u1' as never)).rejects.toMatchObject({
        code: 'IAM_ENGINE_PARAM_INVALID',
        meta: { name: 'rows' },
      })
      expect(await adapter.getSubjectScopedRoles('u1')).toEqual([{ role: 'admin', scope: 'org-1' }])
    },
  )

  // A bare string was walked as its characters, so `alice` stayed cached.
  it.each([
    ['a bare string', 'alice'],
    ['null', null],
    ['undefined', undefined],
    ['a list with an empty id', ['alice', '']],
    ['a list with a number', ['alice', 7]],
  ])('invalidateSubjects refuses %s', (_name, ids) => {
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles: GRANTABLE }) })
    const cleared = vi.spyOn(engine.cache, 'invalidateSubject')
    expect(() => engine.admin.invalidateSubjects(ids as never)).toThrow(
      expect.objectContaining({ code: 'IAM_ENGINE_PARAM_INVALID' }),
    )
    expect(cleared).not.toHaveBeenCalled()
  })
})

// A misspelt `scope` read as none revoked the role at every scope, more than was asked.
describe('IAdmin revokes the engine cannot read as written', () => {
  const held = async (adapter: IamMemoryAdapter) => ({
    global: await adapter.getSubjectRoles('u1'),
    scoped: await adapter.getSubjectScopedRoles('u1'),
  })
  const seeded = async () => {
    const adapter = new IamMemoryAdapter({ roles: GRANTABLE })
    await adapter.assignRole('u1', 'admin')
    await adapter.assignRole('u1', 'admin', 'org-1')
    await adapter.assignRole('u1', 'admin', 'org-2')
    return adapter
  }

  it('refuses a revoke row with a misspelt scope, and removes no grant', async () => {
    const adapter = await seeded()
    const before = await held(adapter)
    const refused = await new IamEngine({ adapter }).admin
      .revokeRoles([
        { roleId: 'admin', scope: 'org-2', subjectId: 'u1' },
        { roleId: 'admin', scpoe: 'org-1', subjectId: 'u1' } as never,
      ])
      .then(
        () => undefined,
        (e: unknown) => e,
      )
    expect(refused).toMatchObject({ code: 'IAM_VALIDATION_FAILED', meta: { kind: 'request' } })
    expect((refused as { meta: { issues: string[] } }).meta.issues[0]).toMatch(/rows\[1\]\.scpoe.*nearest: scope/)
    expect(await held(adapter)).toEqual(before)
  })

  it.each([
    ['a scope given as an option', { scpoe: 'org-1' }, /opts\.scpoe"/],
    ['a misspelt actor', { actr: 'ops' }, /opts\.actr".*nearest: actor/],
  ])('refuses %s on a single revoke and on a batch row, and removes no grant', async (_name, opts, issue) => {
    const adapter = await seeded()
    const before = await held(adapter)
    const engine = new IamEngine({ adapter })
    const single = await engine.admin.revokeRole('u1', 'admin', undefined, opts as never).then(
      () => undefined,
      (e: unknown) => e,
    )
    const batch = await engine.admin.revokeRoles([{ opts: opts as never, roleId: 'admin', subjectId: 'u1' }]).then(
      () => undefined,
      (e: unknown) => e,
    )
    for (const refused of [single, batch]) {
      expect(refused).toMatchObject({ code: 'IAM_VALIDATION_FAILED', meta: { kind: 'request' } })
      expect((refused as { meta: { issues: string[] } }).meta.issues[0]).toMatch(issue)
    }
    expect(await held(adapter)).toEqual(before)
  })

  it('CONTROL: takes a revoke row and options it knows', async () => {
    const adapter = await seeded()
    const engine = new IamEngine({ adapter })
    await engine.admin.revokeRoles([{ opts: { actor: 'ops' }, roleId: 'admin', scope: 'org-1', subjectId: 'u1' }])
    await engine.admin.revokeRole('u1', 'admin', 'org-2', { actor: 'ops' })
    expect(await held(adapter)).toEqual({ global: ['admin'], scoped: [] })
  })
})

// A batch written row by row is seen half done by a check between two rows. A grant written before the ban beside it,
// or a ban revoked before the grant beside it, allowed in that gap what neither end of the batch allows, and no order
// of the rows closes every such gap. Where neither one statement nor a transaction makes the batch whole, a batch that
// gives one subject more than one role is refused before any write.
describe('IAdmin batch that gives one subject more than one role', () => {
  const ADMIN: AccessControl.IRole = {
    id: 'admin',
    name: 'Admin',
    permissions: [{ action: 'edit', resource: 'post' }],
  }
  const BANNED: AccessControl.IRole = { id: 'banned', name: 'Banned', permissions: [] }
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
  const BAN_AND_GRANT = [
    { roleId: 'admin', subjectId: 'bob' },
    { roleId: 'banned', subjectId: 'bob' },
  ]
  const notAtomic = { code: 'IAM_ENGINE_BATCH_NOT_ATOMIC', meta: { subjectId: 'bob' } }

  /** A memory adapter, with no one-statement batch form, that records each grant and revoke it writes. */
  function store() {
    const adapter = new IamMemoryAdapter({ policies: [BAN], roles: [ADMIN, BANNED] })
    const written: string[] = []
    const assign = adapter.assignRole.bind(adapter)
    const revoke = adapter.revokeRole.bind(adapter)
    adapter.assignRole = async (subjectId, roleId, scope, opts) => {
      written.push(`+${subjectId}:${roleId}${scope ? `@${scope}` : ''}`)
      await assign(subjectId, roleId, scope, opts)
    }
    adapter.revokeRole = async (subjectId: string, roleId: string, scope?: string) => {
      written.push(`-${subjectId}:${roleId}${scope ? `@${scope}` : ''}`)
      await revoke(subjectId, roleId, scope)
    }
    return { adapter, engine: new IamEngine({ adapter, mode: 'production' }), written }
  }

  it('assignRoles refuses a ban and a grant of one subject outside a transaction, and writes nothing', async () => {
    const { adapter, engine, written } = store()
    await expect(engine.admin.assignRoles(BAN_AND_GRANT)).rejects.toMatchObject(notAtomic)
    expect(written).toEqual([])
    expect(await adapter.getSubjectRoles('bob')).toEqual([])
  })

  it('revokeRoles refuses a ban and a grant of one subject outside a transaction, and removes nothing', async () => {
    const { adapter, engine, written } = store()
    await IamMemoryAdapter.prototype.assignRole.call(adapter, 'bob', 'admin')
    await IamMemoryAdapter.prototype.assignRole.call(adapter, 'bob', 'banned')
    await expect(engine.admin.revokeRoles(BAN_AND_GRANT)).rejects.toMatchObject(notAtomic)
    expect(written).toEqual([])
    expect(await engine.can('bob', 'edit', POST)).toBe(false)
  })

  // SECURITY: the subjects were told apart by their raw ids, so `alice` and `ALICE`, one subject to a store that ignores
  // case, passed as two, and the batch was written row by row.
  describe('two spellings of one subject', () => {
    const SPELLINGS = [
      { roleId: 'admin', subjectId: 'alice' },
      { roleId: 'banned', subjectId: 'ALICE' },
    ]
    const asOne = { code: 'IAM_ENGINE_BATCH_NOT_ATOMIC', meta: { subjectId: 'ALICE' } }

    it('assignRoles refuses them as one subject, and writes nothing', async () => {
      const { engine, written } = store()
      await expect(engine.admin.assignRoles(SPELLINGS)).rejects.toMatchObject(asOne)
      expect(written).toEqual([])
    })

    it('revokeRoles refuses them as one subject, and removes nothing', async () => {
      const { engine, written } = store()
      await expect(engine.admin.revokeRoles(SPELLINGS)).rejects.toMatchObject(asOne)
      expect(written).toEqual([])
    })

    it('moveRoleScopes refuses them as one subject, and moves nothing', async () => {
      const { engine, written } = store()
      const moves = SPELLINGS.map((r) => ({ ...r, fromScope: 'org-1', toScope: 'org-2' }))
      await expect(engine.admin.moveRoleScopes(moves)).rejects.toMatchObject({
        code: 'IAM_ENGINE_SCOPE_MOVE_FAILED',
        meta: { reason: 'not-atomic', subjectId: 'ALICE' },
      })
      expect(written).toEqual([])
    })

    it('CONTROL: two subjects that differ in more than case are written row by row', async () => {
      const { engine, written } = store()
      await engine.admin.assignRoles([
        { roleId: 'admin', subjectId: 'alice' },
        { roleId: 'banned', subjectId: 'alicia' },
      ])
      expect(written).toEqual(['+alice:admin', '+alicia:banned'])
    })
  })

  it('writes the same batch inside withTransaction', async () => {
    const { adapter, engine } = store()
    Object.assign(adapter, { withClient: () => adapter })
    const tx = engine.withTransaction({})
    await tx.admin.assignRoles(BAN_AND_GRANT)
    await tx.pending.flush()
    expect((await adapter.getSubjectRoles('bob')).sort()).toEqual(['admin', 'banned'])
    expect(await engine.can('bob', 'edit', POST)).toBe(false)
  })

  it('writes the same batch in one statement where the adapter has one', async () => {
    const { adapter, engine, written } = store()
    Object.assign(adapter, {
      assignRoleMany: async (rows: readonly { subjectId: string; roleId: string; scope?: string }[]) => {
        for (const r of rows) await IamMemoryAdapter.prototype.assignRole.call(adapter, r.subjectId, r.roleId, r.scope)
        return rows.map(() => 1)
      },
    })
    await engine.admin.assignRoles(BAN_AND_GRANT)
    expect(written).toEqual([])
    expect((await adapter.getSubjectRoles('bob')).sort()).toEqual(['admin', 'banned'])
  })

  it('writes a batch with one role per subject row by row, in the order given', async () => {
    const { engine, written } = store()
    await engine.admin.assignRoles([
      { roleId: 'admin', scope: 'a', subjectId: 'bob' },
      { roleId: 'banned', subjectId: 'carol' },
      { roleId: 'admin', scope: 'c', subjectId: 'bob' },
    ])
    expect(written).toEqual(['+bob:admin@a', '+carol:banned', '+bob:admin@c'])
  })
})

// A batch moved row by row stopped at a row whose role is not stored, with the rows before it moved, though a role no
// store defines is to stop a batch before any row is written.
describe('IAdmin moveRoleScopes over an adapter that checks the role of each move', () => {
  it('refuses a batch with a role no store defines before any row moves', async () => {
    const adapter = new IamMemoryAdapter({ roles: GRANTABLE })
    const move = adapter.updateAssignmentScope.bind(adapter)
    adapter.updateAssignmentScope = async (subjectId, roleId, fromScope, toScope) => {
      if ((await adapter.getRole(roleId)) === null) throw iamUnknownRoleError('custom')
      return move(subjectId, roleId, fromScope, toScope)
    }
    await adapter.assignRole('u1', 'editor', 'org-1')
    const engine = new IamEngine({ adapter })
    await expect(
      engine.admin.moveRoleScopes([
        { fromScope: 'org-1', roleId: 'editor', subjectId: 'u1', toScope: 'org-2' },
        { fromScope: 'org-1', roleId: 'ghost', subjectId: 'u2', toScope: 'org-2' },
      ]),
    ).rejects.toMatchObject({ code: 'IAM_ROLE_NOT_FOUND' })
    expect(await adapter.getSubjectScopedRoles('u1')).toEqual([{ role: 'editor', scope: 'org-1' }])
  })
})

// SECURITY: a revoke typed with another spelling of the scope or the role removed nothing and resolved, so the caller
// took the grant for gone, sent no refusal anywhere, and the subject kept the role at `org-1`.
describe('a revoke under another spelling of a grant the subject holds', () => {
  const seeded = async () => {
    const adapter = new IamMemoryAdapter()
    await adapter.saveRole({
      id: 'editor',
      inherits: [],
      name: 'Editor',
      permissions: [{ action: 'read', resource: 'post' }],
    })
    const revoked = vi.fn()
    const engine = new IamEngine({
      adapter,
      cacheTTL: 0,
      hooks: { onMutation: (event) => void (event.type === 'role.revoked' && revoked(event)) },
    })
    await engine.admin.assignRole('alice', 'editor', 'org-1')
    return { engine, revoked }
  }
  const post = { attributes: {}, type: 'post' }

  it.each([
    ['Org-1', 'editor', 'alice', 'scope'],
    ['org-1 ', 'editor', 'alice', 'scope'],
    ['org-1', 'Editor', 'alice', 'roleId'],
    ['org-1', 'editor', 'Alice', 'subjectId'],
  ])(
    'throws for scope %j, role %j and subject %j, and the grant keeps answering',
    async (scope, roleId, subjectId, name) => {
      const { engine, revoked } = await seeded()
      await expect(engine.admin.revokeRole(subjectId, roleId, scope)).rejects.toMatchObject({
        code: 'IAM_ENGINE_PARAM_INVALID',
        meta: { name, reason: 'collides' },
      })
      await expect(engine.admin.revokeRoles([{ roleId, scope, subjectId }])).rejects.toMatchObject({
        meta: { name, reason: 'collides' },
      })
      expect(revoked).not.toHaveBeenCalled()
      expect(await engine.can('alice', 'read', post, undefined, 'org-1')).toBe(true)
    },
  )

  it('CONTROL: a revoke of a grant held under no spelling stays quiet, and one held exactly removes it', async () => {
    const { engine, revoked } = await seeded()
    await expect(engine.admin.revokeRole('alice', 'editor', 'org-2')).resolves.toBeUndefined()
    await expect(engine.admin.revokeRole('bob', 'editor', 'org-1')).resolves.toBeUndefined()
    await engine.admin.revokeRole('alice', 'editor', 'org-1')
    expect(revoked).toHaveBeenCalled()
    expect(await engine.can('alice', 'read', post, undefined, 'org-1')).toBe(false)
  })
})
