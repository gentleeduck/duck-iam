import { describe, expect, it } from 'vitest'
import { IamEngine } from '../../core/engine/engine'
import type { IamEngineTypes } from '../../core/engine/engine.types'
import { IamError } from '../../core/errors'
import type { AccessControl, IamAdapter, IamPrimitives } from '../../core/types'
import { WINDOWS_NOT_LIVE, wholeSecondFromNow } from './compliance'

// Pins scope moves and batch writes through `engine.admin`, where the engine's fallbacks for optional adapter
// methods make them universal, so every clause runs on every adapter.
type AnyAdapter = IamAdapter.IAdapter<string, string, string, string>

const GRANTABLE: readonly AccessControl.IRole[] = [
  { id: 'editor', name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] },
  { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
]

/** The adapter, the engine over it, and the events that engine emitted. */
interface IHarness {
  readonly adapter: AnyAdapter
  readonly engine: IamEngine<string, string, string, string>
  readonly events: IamEngineTypes.IMutationEvent[]
}

/** A fresh adapter with `GRANTABLE` saved through it (only memory takes a seed), wrapped in an engine. */
async function harness(factory: () => AnyAdapter | Promise<AnyAdapter>): Promise<IHarness> {
  const adapter = await factory()
  for (const role of GRANTABLE) await adapter.saveRole(role)
  const events: IamEngineTypes.IMutationEvent[] = []
  const engine = new IamEngine<string, string, string, string>({
    adapter,
    hooks: { onMutation: (e) => void events.push(e) },
  })
  return { adapter, engine, events }
}

/** The subject's scoped rows, sorted; throws a named error if the adapter has no `getSubjectScopedRoles`. */
async function scopedRows(a: AnyAdapter, subjectId: string): Promise<Array<{ role: string; scope?: string }>> {
  const read = a.getSubjectScopedRoles
  if (!read) throw new Error('runEngineCapabilityCompliance requires an adapter that implements getSubjectScopedRoles')
  const rows = await read.call(a, subjectId)
  // `scope` is not defaulted: a scoped row without one is an adapter bug and must show in the assertion.
  return [...rows]
    .map((r) => ({ role: r.role, scope: r.scope }))
    .sort((x, y) => x.role.localeCompare(y.role) || (x.scope ?? '').localeCompare(y.scope ?? ''))
}

/** Both halves of a subject's holdings, for the cases that assert on each. */
async function holdings(a: AnyAdapter, subjectId: string) {
  return { global: (await a.getSubjectRoles(subjectId)).slice().sort(), scoped: await scopedRows(a, subjectId) }
}

/** What a subject holds, scoped grants whole. */
interface IHeld {
  readonly global: readonly string[]
  readonly scoped: readonly { role: string; scope?: string; attributes?: IamPrimitives.Attributes }[]
}

/** Nothing held. */
const NONE: IHeld = { global: [], scoped: [] }

/** The subject's scoped grants whole, attributes included, sorted. */
async function scopedGrants(
  a: AnyAdapter,
  subjectId: string,
): Promise<Array<{ role: string; scope?: string; attributes?: IamPrimitives.Attributes }>> {
  const read = a.getSubjectScopedRoles
  if (!read) throw new Error('runEngineCapabilityCompliance requires an adapter that implements getSubjectScopedRoles')
  return [...(await read.call(a, subjectId))].sort(
    (x, y) => x.role.localeCompare(y.role) || (x.scope ?? '').localeCompare(y.scope ?? ''),
  )
}

/** Both halves of a subject's holdings, the scoped grants whole. */
async function heldWhole(a: AnyAdapter, subjectId: string): Promise<IHeld> {
  return { global: (await a.getSubjectRoles(subjectId)).slice().sort(), scoped: await scopedGrants(a, subjectId) }
}

/** Whether `assignRole` took the grant. The adapter suite checks that a refusal names the option it refused. */
async function granted(
  a: AnyAdapter,
  subjectId: string,
  roleId: string,
  scope: string | undefined,
  opts: IamAdapter.IAssignOptions,
): Promise<boolean> {
  return a.assignRole(subjectId, roleId, scope, opts).then(
    () => true,
    () => false,
  )
}

/** The batch rows with options: what each grants with, the field naming it, its scope, and what is then held. */
const OPTION_ROWS: ReadonlyArray<
  readonly [string, string, string | undefined, () => IamAdapter.IAssignOptions, IHeld]
> = [
  ...[undefined, 'org-1'].flatMap((scope) =>
    WINDOWS_NOT_LIVE.map(
      ([window, field, options]) =>
        [`${window} ${scope === undefined ? 'with no scope' : 'at a scope'}`, field, scope, options, NONE] as const,
    ),
  ),
  [
    'attributes at a scope',
    'attributes',
    'org-1',
    () => ({ attributes: { tier: 'gold' } }),
    { global: [], scoped: [{ attributes: { tier: 'gold' }, role: 'editor', scope: 'org-1' }] },
  ],
]

/** What the engine can do over an adapter, where that differs between them. */
export interface IEngineCapabilityOptions {
  /**
   * `false` for an adapter with no `updateAssignmentScope`: the engine refuses to move an unscoped grant there, as the
   * revoke with no scope would take the role at every scope. Defaults to `true`.
   */
  readonly movesUnscopedGrants?: boolean
}

/**
 * Registers the engine-level capability suite for one adapter.
 * NOTE: the adapter must implement `getSubjectScopedRoles`; every scope assertion reads back through it.
 *
 * @param adapterName - Name used in describe blocks.
 * @param factory - Returns a fresh, empty adapter per call.
 * @param options - What differs for this adapter; see {@link IEngineCapabilityOptions}.
 * @example
 * ```ts
 * runEngineCapabilityCompliance('MyAdapter', () => new MyAdapter({ ... }))
 * ```
 */
export function runEngineCapabilityCompliance(
  adapterName: string,
  factory: () => AnyAdapter | Promise<AnyAdapter>,
  options: IEngineCapabilityOptions = {},
): void {
  const movesUnscoped = options.movesUnscopedGrants !== false
  /** Runs `move`, which moves an unscoped grant, or checks that the engine refuses it where it cannot. */
  const unscopedMove = async (move: () => Promise<unknown>): Promise<void> => {
    if (movesUnscoped) {
      await move()
      return
    }
    await expect(move()).rejects.toMatchObject({
      code: 'IAM_ENGINE_SCOPE_MOVE_FAILED',
      meta: { reason: 'unscoped' },
    })
  }
  describe(`IamEngine capability compliance: ${adapterName}`, () => {
    describe('admin.updateAssignmentScope', () => {
      it('moves a scoped assignment, leaving exactly one row', async () => {
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-1', 'editor', 'org-1')

        await engine.admin.updateAssignmentScope('user-1', 'editor', 'org-1', 'org-2')

        // One row, not two - the destination must not sit beside the source.
        expect(await holdings(adapter, 'user-1')).toEqual({ global: [], scoped: [{ role: 'editor', scope: 'org-2' }] })
      })

      it('creates nothing when the subject holds no such grant', async () => {
        // A move is not an upsert: with no row at `org-1` there is nothing to move.
        const { adapter, engine } = await harness(factory)

        await engine.admin.updateAssignmentScope('user-1', 'editor', 'org-1', 'org-2')

        expect(await holdings(adapter, 'user-1')).toEqual({ global: [], scoped: [] })
      })

      it('emits no scope-changed event when nothing moved', async () => {
        // A downstream replicator would otherwise create the grant this engine declined to create.
        const { engine, events } = await harness(factory)

        await engine.admin.updateAssignmentScope('user-1', 'editor', 'org-1', 'org-2')

        expect(events.filter((e) => e.type === 'role.scope-changed')).toEqual([])
      })

      it('emits exactly one scope-changed event carrying both ends and the actor', async () => {
        const { adapter, engine, events } = await harness(factory)
        await adapter.assignRole('user-1', 'editor', 'org-1')

        await engine.admin.updateAssignmentScope('user-1', 'editor', 'org-1', 'org-2', 'ops@example.com')

        const moved = events.filter((e) => e.type === 'role.scope-changed')
        expect(moved).toHaveLength(1)
        expect(moved[0]).toMatchObject({
          actor: 'ops@example.com',
          fromScope: 'org-1',
          roleId: 'editor',
          subjectId: 'user-1',
          toScope: 'org-2',
        })
      })

      it('the from-scope has to match - a row in another scope is not moved', async () => {
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-1', 'editor', 'org-3')

        await engine.admin.updateAssignmentScope('user-1', 'editor', 'org-1', 'org-2')

        expect(await scopedRows(adapter, 'user-1')).toEqual([{ role: 'editor', scope: 'org-3' }])
      })

      it('the role has to match - another role in the same scope is not moved', async () => {
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-1', 'viewer', 'org-1')

        await engine.admin.updateAssignmentScope('user-1', 'editor', 'org-1', 'org-2')

        expect(await scopedRows(adapter, 'user-1')).toEqual([{ role: 'viewer', scope: 'org-1' }])
      })

      it('the subject has to match - another subject holding the same grant is untouched', async () => {
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-2', 'editor', 'org-1')

        await engine.admin.updateAssignmentScope('user-1', 'editor', 'org-1', 'org-2')

        expect(await holdings(adapter, 'user-1')).toEqual({ global: [], scoped: [] })
        expect(await scopedRows(adapter, 'user-2')).toEqual([{ role: 'editor', scope: 'org-1' }])
      })

      it('undefined as the to-scope promotes a scoped grant to a global one', async () => {
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-1', 'editor', 'org-1')

        await engine.admin.updateAssignmentScope('user-1', 'editor', 'org-1', undefined)

        expect(await holdings(adapter, 'user-1')).toEqual({ global: ['editor'], scoped: [] })
      })

      it('undefined as the from-scope narrows a global grant into a scope', async () => {
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-1', 'editor')

        await unscopedMove(() => engine.admin.updateAssignmentScope('user-1', 'editor', undefined, 'org-1'))

        expect(await holdings(adapter, 'user-1')).toEqual(
          movesUnscoped
            ? { global: [], scoped: [{ role: 'editor', scope: 'org-1' }] }
            : { global: ['editor'], scoped: [] },
        )
      })

      it('narrowing a global grant keeps the scoped grants of that role', async () => {
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-1', 'editor')
        await adapter.assignRole('user-1', 'editor', 'org-9')

        await unscopedMove(() => engine.admin.updateAssignmentScope('user-1', 'editor', undefined, 'org-1'))

        expect(await scopedRows(adapter, 'user-1')).toEqual(
          movesUnscoped
            ? [
                { role: 'editor', scope: 'org-1' },
                { role: 'editor', scope: 'org-9' },
              ]
            : [{ role: 'editor', scope: 'org-9' }],
        )
      })

      it('an unscoped row is not what a scoped move is looking for', async () => {
        // Matching the global row would widen every scoped move to "or the global grant".
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-1', 'editor')

        await engine.admin.updateAssignmentScope('user-1', 'editor', 'org-1', 'org-2')

        expect(await holdings(adapter, 'user-1')).toEqual({ global: ['editor'], scoped: [] })
      })

      it('moving onto a scope the subject already holds does not leave two rows', async () => {
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-1', 'editor', 'org-1')
        await adapter.assignRole('user-1', 'editor', 'org-2')

        await engine.admin.updateAssignmentScope('user-1', 'editor', 'org-1', 'org-2')

        expect(await scopedRows(adapter, 'user-1')).toEqual([{ role: 'editor', scope: 'org-2' }])
      })

      it('moving a grant to the scope it already has keeps it', async () => {
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-1', 'editor', 'org-1')
        await adapter.assignRole('user-1', 'viewer')

        await engine.admin.updateAssignmentScope('user-1', 'editor', 'org-1', 'org-1')
        await unscopedMove(() => engine.admin.updateAssignmentScope('user-1', 'viewer', undefined, undefined))

        expect(await holdings(adapter, 'user-1')).toEqual({
          global: ['viewer'],
          scoped: [{ role: 'editor', scope: 'org-1' }],
        })
      })

      it('moveRoleScopes applies every row and reports one outcome each', async () => {
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-1', 'editor', 'org-1')
        await adapter.assignRole('user-2', 'viewer', 'org-1')

        const result = await engine.admin.moveRoleScopes([
          { fromScope: 'org-1', roleId: 'editor', subjectId: 'user-1', toScope: 'org-2' },
          { fromScope: 'org-1', roleId: 'viewer', subjectId: 'user-2', toScope: 'org-2' },
        ])

        expect(result.applied).toBe(2)
        expect(result.outcomes.every((o) => o.ok)).toBe(true)
        expect(await scopedRows(adapter, 'user-1')).toEqual([{ role: 'editor', scope: 'org-2' }])
        expect(await scopedRows(adapter, 'user-2')).toEqual([{ role: 'viewer', scope: 'org-2' }])
      })

      it('a batch is not all-or-nothing about matching - a missing row moves nothing of its own', async () => {
        // Row two names a missing grant: it must not be created, and must not stop row one.
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-1', 'editor', 'org-1')

        await engine.admin.moveRoleScopes([
          { fromScope: 'org-1', roleId: 'editor', subjectId: 'user-1', toScope: 'org-2' },
          { fromScope: 'org-1', roleId: 'viewer', subjectId: 'user-2', toScope: 'org-2' },
        ])

        expect(await scopedRows(adapter, 'user-1')).toEqual([{ role: 'editor', scope: 'org-2' }])
        expect(await holdings(adapter, 'user-2')).toEqual({ global: [], scoped: [] })
      })
    })

    describe('admin.assignRoles', () => {
      it('stores the same rows the loop would have', async () => {
        const { adapter, engine } = await harness(factory)

        const result = await engine.admin.assignRoles([
          { roleId: 'editor', subjectId: 'user-1' },
          { roleId: 'viewer', scope: 'org-1', subjectId: 'user-2' },
        ])

        expect(result.applied).toBe(2)
        expect(await holdings(adapter, 'user-1')).toEqual({ global: ['editor'], scoped: [] })
        expect(await holdings(adapter, 'user-2')).toEqual({ global: [], scoped: [{ role: 'viewer', scope: 'org-1' }] })
      })

      // Written one row after another, a check between two rows of one subject could see a grant without the ban
      // beside it, so such a batch is written in one statement or refused outside a transaction.
      it('gives one subject two roles in one statement, or refuses the batch and writes nothing', async () => {
        const { adapter, engine } = await harness(factory)
        const rows = [
          { roleId: 'editor', subjectId: 'user-1' },
          { roleId: 'viewer', scope: 'org-1', subjectId: 'user-1' },
        ] as const

        if (adapter.assignRoleMany) {
          expect((await engine.admin.assignRoles(rows)).applied).toBe(2)
          return
        }
        await expect(engine.admin.assignRoles(rows)).rejects.toMatchObject({
          code: 'IAM_ENGINE_BATCH_NOT_ATOMIC',
          meta: { subjectId: 'user-1' },
        })
        expect(await holdings(adapter, 'user-1')).toEqual({ global: [], scoped: [] })
      })

      it('an already-granted row is still applied - the postcondition holds either way', async () => {
        // `applied` counts rows whose postcondition holds, not statements run, as single-row `assignRole` does.
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-1', 'editor')

        const result = await engine.admin.assignRoles([{ roleId: 'editor', subjectId: 'user-1' }])

        expect(result.applied).toBe(1)
        expect(result.outcomes.every((o) => o.ok)).toBe(true)
        expect((await adapter.getSubjectRoles('user-1')).filter((r) => r === 'editor')).toEqual(['editor'])
      })

      it('the identical triple listed twice leaves one row, not two', async () => {
        const { adapter, engine } = await harness(factory)

        await engine.admin.assignRoles([
          { roleId: 'editor', scope: 'org-1', subjectId: 'user-1' },
          { roleId: 'editor', scope: 'org-1', subjectId: 'user-1' },
        ])

        expect(await scopedRows(adapter, 'user-1')).toEqual([{ role: 'editor', scope: 'org-1' }])
      })

      // SECURITY: on an adapter with no assignRoleMany the engine writes row by row. The rows before an unknown role
      // landed, and the same error left bob an admin on four adapters and not on drizzle.
      it('a row whose role nothing defines stops the batch before its first write', async () => {
        const { adapter, engine, events } = await harness(factory)

        const refused = await engine.admin
          .assignRoles([
            { roleId: 'editor', subjectId: 'user-1' },
            { roleId: 'ghost', subjectId: 'user-2' },
            { roleId: 'viewer', scope: 'org-1', subjectId: 'user-3' },
          ])
          .then(
            () => undefined,
            (e: unknown) => e,
          )

        expect((refused as { code?: unknown } | undefined)?.code).toBe('IAM_ROLE_NOT_FOUND')
        expect([await holdings(adapter, 'user-1'), await holdings(adapter, 'user-3')]).toEqual([
          { global: [], scoped: [] },
          { global: [], scoped: [] },
        ])
        expect(events).toEqual([])
      })
    })

    // SECURITY: a grant keeps its window and its attributes through every write the engine makes, or the write is
    // refused. Dropped, an ended grant came back live, one not yet begun was live at once, and the attributes a deny
    // reads were gone. A move clause goes on only where the adapter took the grant it moves; the adapter suite checks
    // that a refusal names the option.
    describe('grant windows and attributes', () => {
      it.each(WINDOWS_NOT_LIVE)(
        'admin.updateAssignmentScope keeps %s, or does not move the grant',
        async (_window, _field, options) => {
          const { adapter, engine } = await harness(factory)
          if (!(await granted(adapter, 'user-1', 'editor', 'org-1', options()))) return

          await engine.admin.updateAssignmentScope('user-1', 'editor', 'org-1', 'org-2').catch((err: unknown) => {
            expect(err).toBeInstanceOf(IamError)
          })

          expect(await holdings(adapter, 'user-1')).toEqual(NONE)
        },
      )

      it('admin.updateAssignmentScope keeps the end and the attributes of the grant, or does not move it', async () => {
        const { adapter, engine } = await harness(factory)
        const expiresAt = wholeSecondFromNow(3_600_000)
        const attributes = { tier: 'gold' }
        if (!(await granted(adapter, 'user-1', 'editor', 'org-1', { attributes, expiresAt }))) return

        const moved = await engine.admin.updateAssignmentScope('user-1', 'editor', 'org-1', 'org-2').then(
          () => true,
          (err: unknown) => {
            expect(err).toBeInstanceOf(IamError)
            return false
          },
        )

        expect(await scopedGrants(adapter, 'user-1')).toEqual([
          { attributes, role: 'editor', scope: moved ? 'org-2' : 'org-1' },
        ])
        if (adapter.getSubjectGrantBoundary) {
          expect(await adapter.getSubjectGrantBoundary('user-1')).toBe(expiresAt.getTime())
        }
      })

      // The row with options comes first: on the engine's row-by-row path, a refusal at a later row leaves the rows
      // before it written, and their events sent, and this clause is about the options alone.
      it.each(OPTION_ROWS)(
        'admin.assignRoles honours %s on a row, or refuses the batch by name',
        async (_label, field, scope, options, held) => {
          const { adapter, engine, events } = await harness(factory)

          const refused = await engine.admin
            .assignRoles([
              { opts: options(), roleId: 'editor', scope, subjectId: 'user-1' },
              { roleId: 'viewer', subjectId: 'user-2' },
            ])
            .then(
              () => undefined,
              (e: unknown) => e,
            )

          if (refused !== undefined) {
            expect(refused).toMatchObject({
              code: 'IAM_ASSIGN_OPTIONS_UNSUPPORTED',
              meta: { fields: expect.arrayContaining([field]) },
            })
            expect([await holdings(adapter, 'user-1'), await holdings(adapter, 'user-2'), events]).toEqual([
              NONE,
              NONE,
              [],
            ])
            return
          }
          expect([await heldWhole(adapter, 'user-1'), await holdings(adapter, 'user-2')]).toEqual([
            held,
            { global: ['viewer'], scoped: [] },
          ])
        },
      )
    })

    describe('admin.revokeRoles', () => {
      // A row with no scope takes the role at every scope, the scoped grant of `editor` included.
      it('removes the same rows the loop would have', async () => {
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-1', 'editor')
        await adapter.assignRole('user-1', 'editor', 'org-1')
        await adapter.assignRole('user-2', 'viewer', 'org-1')

        const result = await engine.admin.revokeRoles([
          { roleId: 'editor', subjectId: 'user-1' },
          { roleId: 'viewer', scope: 'org-1', subjectId: 'user-2' },
        ])

        expect(result.applied).toBe(2)
        expect(await holdings(adapter, 'user-1')).toEqual({ global: [], scoped: [] })
        expect(await holdings(adapter, 'user-2')).toEqual({ global: [], scoped: [] })
      })

      it('takes two roles of one subject in one statement, or refuses the batch and removes nothing', async () => {
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-1', 'editor')
        await adapter.assignRole('user-1', 'viewer', 'org-1')
        const rows = [
          { roleId: 'editor', subjectId: 'user-1' },
          { roleId: 'viewer', scope: 'org-1', subjectId: 'user-1' },
        ] as const

        if (adapter.revokeRoleMany) {
          expect((await engine.admin.revokeRoles(rows)).applied).toBe(2)
          return
        }
        await expect(engine.admin.revokeRoles(rows)).rejects.toMatchObject({
          code: 'IAM_ENGINE_BATCH_NOT_ATOMIC',
          meta: { subjectId: 'user-1' },
        })
        expect(await holdings(adapter, 'user-1')).toEqual({
          global: ['editor'],
          scoped: [{ role: 'viewer', scope: 'org-1' }],
        })
      })

      it('revoking a grant that was never there changes nothing and creates nothing', async () => {
        const { adapter, engine } = await harness(factory)
        await adapter.assignRole('user-1', 'viewer', 'org-1')

        const result = await engine.admin.revokeRoles([{ roleId: 'editor', scope: 'org-9', subjectId: 'user-1' }])

        expect(result.outcomes.every((o) => o.ok)).toBe(true)
        expect(await scopedRows(adapter, 'user-1')).toEqual([{ role: 'viewer', scope: 'org-1' }])
      })
    })
  })
}
