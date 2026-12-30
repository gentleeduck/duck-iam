import { describe, expect, it } from 'vitest'
import { hasIamErrorCode, IamError, metaOf } from '../../core/errors'
import { resolveEffectiveRoles } from '../../core/rbac'
import type { AccessControl, IamAdapter, IamPrimitives } from '../../core/types'
import type { OptionalMethod, OptionalSupport } from './optional-support'

// Adapter compliance suite: every adapter, shipped or third-party, must give the same results for these scenarios.

type AnyAdapter = IamAdapter.IAdapter<string, string, string, string>

const samplePolicy: AccessControl.IPolicy = {
  id: 'p-compliance',
  name: 'Compliance Test Policy',
  algorithm: 'deny-overrides',
  rules: [
    {
      id: 'r1',
      effect: 'allow',
      priority: 10,
      actions: ['read'],
      resources: ['post'],
      conditions: { all: [] },
    },
  ],
}

const sampleRole: AccessControl.IRole = {
  id: 'editor',
  name: 'Editor',
  permissions: [{ action: 'read', resource: 'post' }],
}

/**
 * Ids that begin with ones the clauses ask about: `org-10` begins with `org-1`, and `user-10` with `user-1`. A clause
 * holds one beside the id it asks about, so a read or a revoke that matches by prefix reaches it and fails there.
 */
const PREFIXED = { scope: 'org-10', subject: 'user-10' } as const

/** One row past the first page of a driver that answers 1,000 rows at a time, as PostgREST does by default. */
const PAST_ONE_PAGE = 1_001

/**
 * A moment `offsetMs` from now, on a whole second, so a store whose column keeps whole seconds holds it as it is.
 * Read at each call, so a clause never sees a moment that was ahead when the suite loaded and has passed since.
 */
export function wholeSecondFromNow(offsetMs: number): Date {
  return new Date(Math.floor(Date.now() / 1000) * 1000 + offsetMs)
}

/**
 * The windows the window clauses grant with: one that has ended and one not yet begun, so a grant that kept either is
 * not live, and one that lost it is. Each names the option an adapter that keeps no window refuses.
 */
export const WINDOWS_NOT_LIVE: readonly (readonly [
  string,
  'expiresAt' | 'startsAt',
  () => IamAdapter.IAssignOptions,
])[] = [
  ['an end that has passed', 'expiresAt', () => ({ expiresAt: wholeSecondFromNow(-60_000) })],
  ['a start still ahead', 'startsAt', () => ({ startsAt: wholeSecondFromNow(3_600_000) })],
]

/** Parses a row as one arrives at runtime (HTTP body, config file), so tests can pass shapes the types forbid. */
function fromJson(json: string) {
  return JSON.parse(json)
}

/** A fresh adapter with `editor` and `viewer` stored, since `assignRole` refuses a role that is not stored. */
async function seeded(factory: () => AnyAdapter | Promise<AnyAdapter>): Promise<AnyAdapter> {
  const a = await factory()
  await a.saveRole(sampleRole)
  await a.saveRole({ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] })
  return a
}

/** Asserts an `assignRole` refusal names the unsupported option, and returns which fields it named. */
function assignOptionFields(refusal: unknown): readonly string[] | undefined {
  expect(refusal).toBeInstanceOf(IamError)
  return metaOf(refusal as IamError<'IAM_ASSIGN_OPTIONS_UNSUPPORTED'>, 'IAM_ASSIGN_OPTIONS_UNSUPPORTED').fields
}

/** The writes {@link IComplianceOptions.failingStore} makes the store fail, one at a time. */
export const STORE_WRITES = [
  'savePolicy',
  'deletePolicy',
  'saveRole',
  'deleteRole',
  'assignRole',
  'revokeRole',
  'setSubjectAttributes',
  'updateAssignmentScope',
  'assignRoleMany',
  'revokeRoleMany',
] as const

/** One of {@link STORE_WRITES}: the adapter method whose call to the store fails. */
export type StoreWrite = (typeof STORE_WRITES)[number]

/** For each write, the calls that set it up, then the write itself, on an adapter that implements it. */
const WRITE_CALLS: Readonly<
  Record<
    StoreWrite,
    { readonly setUp: (a: AnyAdapter) => Promise<unknown>; readonly write: (a: AnyAdapter) => unknown }
  >
> = {
  assignRole: { setUp: (a) => a.saveRole(sampleRole), write: (a) => a.assignRole('user-1', 'editor') },
  assignRoleMany: {
    setUp: (a) => a.saveRole(sampleRole),
    write: (a) => a.assignRoleMany?.([{ roleId: 'editor', subjectId: 'user-1' }]),
  },
  deletePolicy: { setUp: (a) => a.savePolicy(samplePolicy), write: (a) => a.deletePolicy(samplePolicy.id) },
  deleteRole: { setUp: (a) => a.saveRole(sampleRole), write: (a) => a.deleteRole(sampleRole.id) },
  revokeRole: {
    setUp: async (a) => {
      await a.saveRole(sampleRole)
      await a.assignRole('user-1', 'editor')
    },
    write: (a) => a.revokeRole('user-1', 'editor'),
  },
  revokeRoleMany: {
    setUp: async (a) => {
      await a.saveRole(sampleRole)
      await a.assignRole('user-1', 'editor')
    },
    write: (a) => a.revokeRoleMany?.([{ roleId: 'editor', subjectId: 'user-1' }]),
  },
  savePolicy: { setUp: async () => undefined, write: (a) => a.savePolicy(samplePolicy) },
  saveRole: { setUp: async () => undefined, write: (a) => a.saveRole(sampleRole) },
  setSubjectAttributes: {
    setUp: async () => undefined,
    write: (a) => a.setSubjectAttributes('user-1', { suspended: true }),
  },
  updateAssignmentScope: {
    setUp: async (a) => {
      await a.saveRole(sampleRole)
      await a.assignRole('user-1', 'editor', 'org-1')
    },
    write: (a) => a.updateAssignmentScope?.('user-1', 'editor', 'org-1', 'org-2'),
  },
}

/** The writes optional to implement, each with the `supports` key that declares it; a clause runs one where declared. */
const OPTIONAL_WRITES: Readonly<Partial<Record<StoreWrite, OptionalMethod>>> = {
  assignRoleMany: 'assignRoleMany',
  revokeRoleMany: 'revokeRoleMany',
  updateAssignmentScope: 'updateAssignmentScope',
}

/**
 * Declared support and waivers for adapters that cannot meet a clause for a structural reason.
 * NOTE: a waiver covers the wording of a refusal, never the refusal itself.
 */
export interface IComplianceOptions {
  /**
   * Which optional methods the adapter implements; the only input deciding which clauses are registered.
   * NOTE: declared, not probed, so a method that disappears fails `optional-method-matrix.test.ts` instead of skipping.
   */
  readonly supports: OptionalSupport

  /**
   * The adapter's server owns role storage, so the unknown-role refusal is the server's text. Only `IamHttpAdapter`.
   * The assign must still reject; only the wording clauses are waived.
   */
  readonly delegatesRoleExistence?: boolean

  /**
   * The adapter's server removes the grant, so the refusal of a revoke under another spelling is the server's. Only
   * `IamHttpAdapter`.
   */
  readonly delegatesRevoke?: boolean

  /**
   * The store takes two spellings of an id for one, as a database collation that ignores case does, so a revoke under
   * another spelling reaches the grant and removes it.
   */
  readonly foldsIds?: boolean

  /**
   * Returns a fresh, empty adapter over a store that fails the call `write` makes to it, as a dropped connection
   * would; the calls a clause makes first, to set the write up, work. When given, the suite checks that each write
   * rejects then, and resolves on a store from `factory`.
   * SECURITY: an adapter that caught the store's error and resolved passed every other clause. `admin.revokeRole` then
   * reported the grant revoked and sent `role.revoked`, while the grant kept granting. A store the suite cannot make
   * fail is the author's to test.
   */
  readonly failingStore?: (write: StoreWrite) => AnyAdapter | Promise<AnyAdapter>
}

/**
 * Registers the compliance suite for one adapter.
 *
 * @param adapterName - Name used in describe blocks.
 * @param factory - Returns a fresh, empty adapter per call; no state may be shared between calls.
 * @param opts - Declared support and structural waivers; see {@link IComplianceOptions}.
 * @example
 * ```ts
 * import { runAdapterCompliance } from '../../__compliance__/compliance'
 * runAdapterCompliance('MyAdapter', () => new MyAdapter({ ... }), { supports: { ... } })
 * ```
 */
export function runAdapterCompliance(
  adapterName: string,
  factory: () => AnyAdapter | Promise<AnyAdapter>,
  opts: IComplianceOptions,
): void {
  const { supports } = opts
  // Bound scoped-role reader that throws when the declared method is missing, rather than skipping the read-back.
  const requireScoped = (
    a: AnyAdapter,
  ): ((subjectId: string) => Promise<readonly { role: string; scope?: string }[]>) => {
    const read = a.getSubjectScopedRoles
    if (!read) throw new Error(`${adapterName} is recorded as implementing getSubjectScopedRoles`)
    return (subjectId) => read.call(a, subjectId)
  }
  // Bound scope-move writer that throws when the declared method is missing, rather than skipping the assertion.
  const requireMove = (
    a: AnyAdapter,
  ): ((
    subjectId: string,
    roleId: string,
    fromScope: string | undefined,
    toScope: string | undefined,
  ) => Promise<boolean>) => {
    const move = a.updateAssignmentScope
    if (!move) throw new Error(`${adapterName} is recorded as implementing updateAssignmentScope`)
    return (subjectId, roleId, fromScope, toScope) => move.call(a, subjectId, roleId, fromScope, toScope)
  }
  /**
   * Where the window and grant-attribute clauses grant: with no scope, and at a scope where the adapter reads scoped
   * grants. SECURITY: an adapter that filtered windows on its unscoped read alone kept an ended scoped grant granting.
   */
  const places: Array<[string, string | undefined]> = supports.getSubjectScopedRoles
    ? [
        ['with no scope', undefined],
        ['at a scope', 'org-1'],
      ]
    : [['with no scope', undefined]]
  /** What `subjectId` holds where a grant at `scope` is read: its unscoped role ids, or its scoped grants whole. */
  const heldWhere = async (a: AnyAdapter, subjectId: string, scope: string | undefined): Promise<readonly unknown[]> =>
    scope === undefined ? await a.getSubjectRoles(subjectId) : await requireScoped(a)(subjectId)
  /** What {@link heldWhere} answers when the subject holds `editor` at `scope`, with the grant's `attributes`. */
  const editorAt = (scope: string | undefined, attributes?: IamPrimitives.Attributes): readonly unknown[] =>
    scope === undefined ? ['editor'] : [{ role: 'editor', scope, ...(attributes !== undefined && { attributes }) }]
  /** A batch row's options: a label, the field that names them, where the row grants, the options, what is then held. */
  type OptionRow = [string, string, string | undefined, () => IamAdapter.IAssignOptions, readonly unknown[]]
  const windowRows = places.flatMap(([place, scope]) =>
    WINDOWS_NOT_LIVE.map(([window, field, options]): OptionRow => [`${window} ${place}`, field, scope, options, []]),
  )
  const attributesRow: OptionRow = [
    'attributes at a scope',
    'attributes',
    'org-1',
    () => ({ attributes: { tier: 'gold' } }),
    editorAt('org-1', { tier: 'gold' }),
  ]
  const optionRows: OptionRow[] = supports.getSubjectScopedRoles ? [...windowRows, attributesRow] : windowRows
  describe(`IamAdapter compliance: ${adapterName}`, () => {
    describe('IPolicyStore', () => {
      it('listPolicies returns [] on empty store', async () => {
        const a = await factory()
        expect(await a.listPolicies()).toEqual([])
      })

      it('getPolicy returns null on miss', async () => {
        const a = await factory()
        expect(await a.getPolicy('missing')).toBeNull()
      })

      it('savePolicy + getPolicy round-trips', async () => {
        const a = await factory()
        await a.savePolicy(samplePolicy)
        const got = await a.getPolicy(samplePolicy.id)
        expect(got?.id).toBe(samplePolicy.id)
        expect(got?.name).toBe(samplePolicy.name)
        expect(got?.algorithm).toBe(samplePolicy.algorithm)
        expect(got?.rules.length).toBe(1)
      })

      // Same keys back on every backend. `version` reads as 1 because the SQL column cannot store "absent", so every
      // adapter defaults it on write.
      it('savePolicy + getPolicy returns the same shape on every backend', async () => {
        const a = await factory()
        await a.savePolicy(samplePolicy)
        const got = await a.getPolicy(samplePolicy.id)
        expect(got).not.toBeNull()
        expect(Object.keys(got ?? {}).sort()).toEqual(['algorithm', 'id', 'name', 'rules', 'version'])
        expect(got?.version).toBe(1)
      })

      // Saving a read-back row must not change it, or an export/import round trip would alter its own input.
      it('a saved policy and the same policy re-saved are identical', async () => {
        const a = await factory()
        await a.savePolicy(samplePolicy)
        const once = await a.getPolicy(samplePolicy.id)
        const b = await factory()
        if (once !== null) await b.savePolicy(once)
        expect(await b.getPolicy(samplePolicy.id)).toEqual(once)
      })

      // The normaliser drops absent optional keys, not populated ones.
      it('savePolicy + getPolicy preserves supplied optional fields', async () => {
        const a = await factory()
        const full = { ...samplePolicy, description: 'D', targets: { actions: ['read'] }, version: 7 }
        await a.savePolicy(full)
        const got = await a.getPolicy(full.id)
        expect(Object.keys(got ?? {}).sort()).toEqual([
          'algorithm',
          'description',
          'id',
          'name',
          'rules',
          'targets',
          'version',
        ])
        expect(got?.version).toBe(7)
        expect(got?.description).toBe('D')
        expect(got?.targets).toEqual({ actions: ['read'] })
      })

      // A misspelled field is refused on every adapter, not dropped by some and kept by others.
      it('savePolicy refuses a field outside the policy type', async () => {
        const a = await factory()
        // A variable, not a literal, so no excess-property check applies, as for a row parsed from JSON.
        const withExtra = { ...samplePolicy, wat: 'extra' }
        await expect(a.savePolicy(withExtra)).rejects.toThrow('IAM_VALIDATION_FAILED')
        expect(await a.getPolicy(samplePolicy.id)).toBeNull()
      })

      it('savePolicy overwrites existing entry (upsert semantics)', async () => {
        const a = await factory()
        await a.savePolicy(samplePolicy)
        await a.savePolicy({ ...samplePolicy, name: 'Renamed' })
        const got = await a.getPolicy(samplePolicy.id)
        expect(got?.name).toBe('Renamed')
      })

      it('deletePolicy removes the entry', async () => {
        const a = await factory()
        await a.savePolicy(samplePolicy)
        await a.deletePolicy(samplePolicy.id)
        expect(await a.getPolicy(samplePolicy.id)).toBeNull()
      })

      it('listPolicies returns every saved policy', async () => {
        const a = await factory()
        await a.savePolicy({ ...samplePolicy, id: 'p1' })
        await a.savePolicy({ ...samplePolicy, id: 'p2' })
        const list = await a.listPolicies()
        expect(list.map((p) => p.id).sort()).toEqual(['p1', 'p2'])
      })
    })

    describe('IRoleStore', () => {
      it('listRoles returns [] on empty store', async () => {
        const a = await factory()
        expect(await a.listRoles()).toEqual([])
      })

      it('saveRole + getRole round-trips', async () => {
        const a = await factory()
        await a.saveRole(sampleRole)
        const got = await a.getRole(sampleRole.id)
        expect(got?.id).toBe(sampleRole.id)
        expect(got?.name).toBe(sampleRole.name)
        expect(got?.permissions.length).toBe(1)
      })

      it('deleteRole removes the entry', async () => {
        const a = await factory()
        await a.saveRole(sampleRole)
        await a.deleteRole(sampleRole.id)
        expect(await a.getRole(sampleRole.id)).toBeNull()
      })
    })

    describe('whole reads', () => {
      // SECURITY: every stored row, past any page or row cap of the driver. An adapter that read one page passed a
      // suite whose stores never held more than three rows, and a policy or role saved after the thousandth was
      // dropped, a deny with it.
      it(`lists every policy and every role, ${PAST_ONE_PAGE} of each`, async () => {
        const a = await factory()
        const ids = Array.from({ length: PAST_ONE_PAGE }, (_, i) => `row-${String(i).padStart(4, '0')}`)
        for (const id of ids) {
          await a.savePolicy({ ...samplePolicy, id })
          await a.saveRole({ ...sampleRole, id })
        }
        expect((await a.listPolicies()).map((p) => p.id).sort()).toEqual(ids)
        expect((await a.listRoles()).map((r) => r.id).sort()).toEqual(ids)
      }, 60_000)

      // SECURITY: a second save replaces the whole row. An adapter that kept rules, permissions or inherits in child
      // tables written with `ON CONFLICT DO NOTHING` kept what the second save left out, so taking access away did
      // nothing; one whose rules table was keyed on the rule id alone moved a rule into another policy; and one whose
      // role list kept a deleted role offered it as a parent again. Both lists are read before the first write, so a
      // cache of them that the writes never clear shows too.
      it('reads every role and policy back whole after each save and delete', async () => {
        const a = await factory()
        expect([await a.listRoles(), await a.listPolicies()]).toEqual([[], []])
        const viewer: AccessControl.IRole = {
          id: 'viewer',
          name: 'Viewer',
          permissions: [{ action: 'read', resource: 'post' }],
        }
        const read = { action: 'read', resource: 'post' }
        const staff = (inherits: string[], permissions: AccessControl.IPermission[]): AccessControl.IRole => ({
          id: 'staff',
          inherits,
          name: 'Staff',
          permissions,
        })
        const rule = (id: string, effect: 'allow' | 'deny', action: string): AccessControl.IRule => ({
          actions: [action],
          conditions: { all: [] },
          effect,
          id,
          priority: 10,
          resources: ['post'],
        })
        const policy = (id: string, rules: AccessControl.IRule[]): AccessControl.IPolicy => ({
          algorithm: 'deny-overrides',
          id,
          name: `Policy ${id}`,
          rules,
          version: 1,
        })
        const byId = <T extends { id: string }>(rows: readonly T[]): T[] =>
          [...rows].sort((x, y) => (x.id < y.id ? -1 : x.id > y.id ? 1 : 0))
        /** Every read of the store, to compare whole with what was written. */
        const stored = async () => ({
          policies: byId(await a.listPolicies()),
          policyA: await a.getPolicy('p-a'),
          policyB: await a.getPolicy('p-b'),
          roles: byId(await a.listRoles()),
          staff: await a.getRole('staff'),
        })

        await a.saveRole(sampleRole)
        await a.saveRole(viewer)
        const wide = staff(['editor', 'viewer'], [read, { action: 'delete', resource: 'post' }])
        const both = policy('p-a', [rule('r1', 'allow', 'read'), rule('r2', 'deny', 'delete')])
        await a.saveRole(wide)
        await a.savePolicy(both)
        expect(await stored()).toEqual({
          policies: [both],
          policyA: both,
          policyB: null,
          roles: [sampleRole, wide, viewer],
          staff: wide,
        })

        const narrow = staff(['viewer'], [read])
        const one = policy('p-a', [rule('r1', 'allow', 'read')])
        await a.saveRole(narrow)
        await a.savePolicy(one)
        expect(await stored()).toEqual({
          policies: [one],
          policyA: one,
          policyB: null,
          roles: [sampleRole, narrow, viewer],
          staff: narrow,
        })

        // A rule id belongs to its policy: another policy may use it too.
        const other = policy('p-b', [rule('r1', 'deny', 'export')])
        await a.savePolicy(other)
        expect(await stored()).toEqual({
          policies: [one, other],
          policyA: one,
          policyB: other,
          roles: [sampleRole, narrow, viewer],
          staff: narrow,
        })

        await a.deleteRole('staff')
        await a.deletePolicy('p-b')
        expect(await stored()).toEqual({
          policies: [one],
          policyA: one,
          policyB: null,
          roles: [sampleRole, viewer],
          staff: null,
        })
      })
    })

    // Cases where adapters were measured disagreeing. Kept here, not per adapter, so a new adapter cannot miss them.
    describe('cross-adapter edge cases', () => {
      it('deleting a row that is not there is a no-op, not a throw', async () => {
        const a = await factory()
        await expect(a.deletePolicy('never-existed')).resolves.toBeUndefined()
        await expect(a.deleteRole('never-existed')).resolves.toBeUndefined()
      })

      it('deleting twice is a no-op the second time', async () => {
        const a = await factory()
        await a.savePolicy(samplePolicy)
        await a.deletePolicy(samplePolicy.id)
        await expect(a.deletePolicy(samplePolicy.id)).resolves.toBeUndefined()
      })

      it('assigning the same role twice does not duplicate it', async () => {
        const a = await seeded(factory)
        await a.assignRole('user-1', 'editor')
        await a.assignRole('user-1', 'editor')
        expect(await a.getSubjectRoles('user-1')).toEqual(['editor'])
      })

      it('assigning the same scoped role twice does not duplicate it', async () => {
        const a = await seeded(factory)
        await a.assignRole('user-1', 'editor', 'org-1')
        await a.assignRole('user-1', 'editor', 'org-1')
        if (supports.getSubjectScopedRoles) {
          expect(await requireScoped(a)('user-1')).toEqual([{ role: 'editor', scope: 'org-1' }])
        }
      })

      // An unstored role is refused, not stored as a grant that `resolveSubject` would then drop.
      it('assigning a role that does not exist is refused', async () => {
        const a = await factory()
        await expect(a.assignRole('user-1', 'no-such-role')).rejects.toThrow()
        expect(await a.getSubjectRoles('user-1')).toEqual([])
      })

      // The same sentence on every adapter, not a driver error. SECURITY: it omits the role id, which is
      // caller-controlled and reaches operator logs.
      it('the unknown-role refusal reads the same on every adapter that owns its roles', async () => {
        if (opts.delegatesRoleExistence) return
        const a = await factory()
        await expect(a.assignRole('user-1', 'no-such-role')).rejects.toThrow('IAM_ROLE_NOT_FOUND')
      })

      it('the refusal never echoes the role id back', async () => {
        // A catch, not `toThrow`, because this asserts what the message must not contain. Waived when delegating:
        // that text is the server's response body (the reference server quotes the id), not this package's.
        if (opts.delegatesRoleExistence) return
        const a = await factory()
        const caught = await a.assignRole('user-1', 'no-such-role').then(
          () => null,
          (err: unknown) => err,
        )
        expect(caught).not.toBeNull()
        expect(String(caught)).not.toContain('no-such-role')
      })

      it('a role deleted after the grant does not make a new grant assignable', async () => {
        const a = await seeded(factory)
        await a.assignRole('user-1', 'editor')
        await a.deleteRole('editor')
        await expect(a.assignRole('user-2', 'editor')).rejects.toThrow()
      })

      // Grants go with their role, as SQL's `ON DELETE CASCADE` does.
      // SECURITY: an orphan grant would be held again if a role were recreated under the same id.
      it('deleting a role revokes the grants that named it', async () => {
        const a = await seeded(factory)
        await a.assignRole('user-1', 'editor')
        await a.assignRole('user-1', 'viewer')
        await a.assignRole('user-2', 'editor', 'team-a')
        await a.deleteRole('editor')
        expect(await a.getSubjectRoles('user-1')).toEqual(['viewer'])
        if (supports.getSubjectScopedRoles) expect(await requireScoped(a)('user-2')).toEqual([])
      })

      // SECURITY: the grants are deleted, not only hidden. An adapter that kept them and left them out of its reads with
      // a join on the roles table passed the clause above, and saving the role id again gave it back to every holder.
      it('a role saved again after its delete is held by nobody it was granted to', async () => {
        const a = await seeded(factory)
        await a.assignRole('user-1', 'editor')
        await a.assignRole('user-1', 'editor', 'org-1')
        await a.assignRole('user-2', 'editor', 'org-1')
        await a.deleteRole('editor')
        await a.saveRole(sampleRole)
        expect(await a.getSubjectRoles('user-1')).toEqual([])
        if (supports.getSubjectScopedRoles) {
          expect(await requireScoped(a)('user-1')).toEqual([])
          expect(await requireScoped(a)('user-2')).toEqual([])
        }
      })

      // The other thing that names a role id. An edge left behind is `DANGLING_INHERIT`, which `validateRoles`
      // calls an error, and it re-attaches every holder of the child to whatever is recreated under the id.
      it('deleting a role drops the inherits edges that named it', async () => {
        const a = await seeded(factory)
        await a.saveRole({ id: 'staff', inherits: ['editor'], name: 'Staff', permissions: [] })
        await a.deleteRole('editor')
        expect((await a.getRole('staff'))?.inherits ?? []).toEqual([])
        expect((await a.listRoles()).flatMap((r) => r.inherits ?? [])).toEqual([])
      })

      // SECURITY: the escalation the edge sweep exists to stop, end to end.
      it('recreating a deleted role id does not re-grant it through a surviving child', async () => {
        const a = await seeded(factory)
        await a.saveRole({ id: 'staff', inherits: ['editor'], name: 'Staff', permissions: [] })
        await a.assignRole('user-1', 'staff')
        await a.deleteRole('editor')
        await a.saveRole({ id: 'editor', name: 'Editor v2', permissions: [{ action: 'delete', resource: 'post' }] })
        const roles = resolveEffectiveRoles(await a.getSubjectRoles('user-1'), await a.listRoles())
        expect(roles.sort()).toEqual(['staff'])
      })

      // SECURITY: redis spells "no scope" as "", so an empty scope would be stored as a global grant.
      it('an empty-string scope is refused on assign and on revoke', async () => {
        const a = await seeded(factory)
        await expect(a.assignRole('user-1', 'editor', '')).rejects.toThrow('IAM_SCOPE_INVALID')
        await expect(a.revokeRole('user-1', 'editor', '')).rejects.toThrow('IAM_SCOPE_INVALID')
      })

      // SECURITY: a grant matches its scope as text, so one stored at `'*'` answers only a request whose own scope is
      // `"*"`, while the call reported success. A lookup takes `'*'`, so a row written before the guard can be revoked.
      it('a "*" scope is refused on a grant, and nothing is stored', async () => {
        const a = await seeded(factory)
        const refusal = await a.assignRole('user-1', 'editor', '*').then(
          () => null,
          (err: unknown) => err,
        )
        expect(refusal).toBeInstanceOf(IamError)
        expect(metaOf(refusal as IamError<'IAM_SCOPE_INVALID'>, 'IAM_SCOPE_INVALID')).toMatchObject({
          reason: 'wildcard-on-grant',
        })
        expect(await a.getSubjectRoles('user-1')).toEqual([])
        if (supports.getSubjectScopedRoles) expect(await requireScoped(a)('user-1')).toEqual([])
      })

      // The third method that writes a scope. It used to take the two values the other two refuse, and answer
      // `true` — a grant the operator believes moved, stored under a scope no request can name.
      it('updateAssignmentScope refuses the scopes assignRole refuses, and writes nothing', async () => {
        if (!supports.updateAssignmentScope) return
        for (const bad of ['', '*']) {
          const a = await seeded(factory)
          await a.assignRole('user-1', 'editor', 'org-1')
          const move = a.updateAssignmentScope
          if (!move) return
          await expect(move.call(a, 'user-1', 'editor', 'org-1', bad)).rejects.toThrow('IAM_SCOPE_INVALID')
          expect(await requireScoped(a)('user-1')).toEqual([{ role: 'editor', scope: 'org-1' }])
        }
      })

      // `'*'` is accepted as a `from`, so a row written before the guard existed can still be moved off it.
      it('updateAssignmentScope refuses an empty from-scope but accepts a legacy "*" one', async () => {
        if (!supports.updateAssignmentScope) return
        const a = await seeded(factory)
        const move = a.updateAssignmentScope
        if (!move) return
        await expect(move.call(a, 'user-1', 'editor', '', 'org-1')).rejects.toThrow('IAM_SCOPE_INVALID')
        await expect(move.call(a, 'user-1', 'editor', '*', 'org-1')).resolves.toBe(false)
      })

      it('an empty-string id is not a readable row', async () => {
        const a = await factory()
        expect(await a.getPolicy('')).toBeNull()
        expect(await a.getRole('')).toBeNull()
        expect(await a.getSubjectRoles('')).toEqual([])
        expect(await a.getSubjectAttributes('')).toEqual({})
      })

      // Ids that clash with an encoding (redis separator, http URL path): an adapter may refuse one with a named
      // error, but must never accept it and then fail to find it.
      it.each([
        ['a key separator', 'a:b'],
        ['a slash', 'a/b'],
        ['an at sign', 'a@b'],
        ['a newline', 'a\nb'],
        ['a percent-encoded slash', 'a%2Fb'],
        ['unicode', 'ロール-✓'],
      ])('either round-trips or refuses a role id containing %s', async (_label, id) => {
        const a = await factory()
        const refusal = await a.saveRole({ ...sampleRole, id }).then(
          () => null,
          (err: unknown) => String(err),
        )
        if (refusal !== null) {
          // Some guards on this path are retrofitted onto IamError (bare-code message), others still throw the
          // older `[@gentleduck/iam:adapter] ...` Error — either is fine, a raw unlabeled crash is not.
          // `String(err)` prefixes a plain Error's name ("Error: "), but never IamError's ("IamError: IAM_...").
          expect(refusal).toMatch(/^(Error: )?\[@gentleduck\/iam:[a-z]+\]|^IamError: IAM_/)
          // The read may throw instead of returning `null` (http does), but must never return a row the write refused.
          const read = await a.getRole(id).catch(() => null)
          expect(read).toBeNull()
          return
        }
        expect((await a.getRole(id))?.id).toBe(id)
        await a.assignRole('user-1', id)
        expect(await a.getSubjectRoles('user-1')).toEqual([id])
        await a.revokeRole('user-1', id)
        expect(await a.getSubjectRoles('user-1')).toEqual([])
      })

      // SECURITY: `__proto__` is the prototype-pollution key; the row must read back and `Object.prototype` stay clean.
      it('treats `__proto__` as an ordinary id', async () => {
        const a = await factory()
        await a.saveRole({ ...sampleRole, id: '__proto__' })
        expect((await a.getRole('__proto__'))?.id).toBe('__proto__')
        expect(Object.hasOwn(Object.prototype, 'id')).toBe(false)
      })

      it('treats `__proto__` as an ordinary attribute key', async () => {
        const a = await factory()
        await a.setSubjectAttributes('user-1', { __proto__: 'x' })
        expect(({} as Record<string, unknown>).polluted).toBeUndefined()
      })

      // Only drizzle stores a validity window. Honour or refuse, never accept and drop: an elapsed grant is not live,
      // and neither is one not yet begun. At a scope too, which the scoped read answers.
      it.each(
        places.flatMap(([place, scope]) =>
          WINDOWS_NOT_LIVE.map(([window, field, options]) => [window, place, scope, field, options] as const),
        ),
      )('either honours %s or refuses it by name, %s', async (_window, _place, scope, field, options) => {
        const a = await seeded(factory)
        const refusal = await a.assignRole('user-1', 'editor', scope, options()).then(
          () => null,
          (err: unknown) => err,
        )
        if (refusal !== null) expect(assignOptionFields(refusal)).toContain(field)
        expect(await heldWhere(a, 'user-1', scope)).toEqual([])
      })

      it.each(places)('either stores assignment attributes or refuses them by name, %s', async (_place, scope) => {
        const a = await seeded(factory)
        const attributes = { tier: 'gold' }
        const refusal = await a.assignRole('user-1', 'editor', scope, { attributes }).then(
          () => null,
          (err: unknown) => err,
        )
        if (refusal !== null) {
          expect(assignOptionFields(refusal)).toContain('attributes')
          expect(await heldWhere(a, 'user-1', scope)).toEqual([])
          return
        }
        // Accepted: the grant is live, and the scoped read answers the attributes it was given.
        expect(await heldWhere(a, 'user-1', scope)).toEqual(editorAt(scope, attributes))
      })

      // SECURITY: a re-assign that asks for another window or other attributes is refused or applied, never accepted
      // and dropped. Drizzle kept the old grant and reported success, so a grant cut short kept granting.
      it.each(places)(
        're-assigning a held grant with another end is refused, or the grant ends then, %s',
        async (_place, scope) => {
          const a = await seeded(factory)
          await a.assignRole('user-1', 'editor', scope)
          const refused = await a
            .assignRole('user-1', 'editor', scope, { expiresAt: wholeSecondFromNow(-60_000) })
            .then(
              () => false,
              (err: unknown) => err instanceof IamError,
            )
          expect(await heldWhere(a, 'user-1', scope)).toEqual(refused ? editorAt(scope) : [])
        },
      )

      it('re-assigning a held grant with other attributes is refused, or the grant takes them', async () => {
        if (!supports.getSubjectScopedRoles) return
        const a = await seeded(factory)
        await a.assignRole('user-1', 'editor', 'org-1')
        const refused = await a.assignRole('user-1', 'editor', 'org-1', { attributes: { tier: 'gold' } }).then(
          () => false,
          (err: unknown) => err instanceof IamError,
        )
        const held = await requireScoped(a)('user-1')
        expect(held).toEqual([
          refused
            ? { role: 'editor', scope: 'org-1' }
            : { attributes: { tier: 'gold' }, role: 'editor', scope: 'org-1' },
        ])
      })

      it.each(places)(
        're-assigning a held grant exactly as it was is no write and no refusal, so a retry is safe, %s',
        async (_place, scope) => {
          const a = await seeded(factory)
          const expiresAt = wholeSecondFromNow(3_600_000)
          const stored = await a.assignRole('user-1', 'editor', scope, { expiresAt }).then(
            () => true,
            () => false,
          )
          if (!stored) return
          await a.assignRole('user-1', 'editor', scope, { expiresAt: new Date(expiresAt.getTime()) })
          expect(await heldWhere(a, 'user-1', scope)).toEqual(editorAt(scope))
        },
      )

      // A non-object `attrs` is refused everywhere, never spread into per-character keys.
      it.each([
        ['a string', '"abc"'],
        ['an array', '[1, 2]'],
        ['null', 'null'],
        ['a number', '7'],
      ])('refuses %s as an attributes payload', async (_label, json) => {
        const a = await factory()
        await expect(a.setSubjectAttributes('user-1', fromJson(json))).rejects.toThrow('IAM_ATTRIBUTES_INVALID')
        expect(await a.getSubjectAttributes('user-1')).toEqual({})
      })

      // SECURITY: a bag a write takes must read back as it was written. A value JSON keeps as another, or a nested
      // one the read refuses as corrupt, made the next write merge onto `{}`, which dropped a deny attribute.
      it('reads back every bag it takes as it was written, and a later write keeps a deny attribute', async () => {
        const a = await factory()
        const bag = {
          flag: false,
          list: ['a', 1, true, null, -0.5],
          nothing: null,
          number: 2 ** 53 + 2,
          prefs: { a: 1, b: 'x', c: null },
          text: 'x\u{1F986}',
        }
        await a.setSubjectAttributes('user-1', { suspended: true })
        await a.setSubjectAttributes('user-1', bag)
        expect(await a.getSubjectAttributes('user-1')).toEqual({ ...bag, suspended: true })
        await a.setSubjectAttributes('user-1', { lastSeen: 1 })
        expect(await a.getSubjectAttributes('user-1')).toEqual({ ...bag, lastSeen: 1, suspended: true })
      })

      it.each<[string, unknown, string]>([
        ['Infinity', { lockedUntil: Infinity }, 'not-finite'],
        ['NaN in a list', { ratios: [1, Number.NaN] }, 'not-finite'],
        ['a nested value', { teams: [{ id: 't1' }] }, 'not-storable'],
        ['undefined', { team: undefined }, 'not-storable'],
        ['a Date', { since: new Date(0) }, 'not-storable'],
        ['a class instance', new Date(0), 'not-plain'],
      ])(
        'refuses a bag holding %s, which no store keeps as it is, and keeps the bag it holds',
        async (_label, attrs, reason) => {
          const a = await factory()
          await a.setSubjectAttributes('user-1', { suspended: true })
          const refusal = await a.setSubjectAttributes('user-1', attrs as never).then(
            () => null,
            (err: unknown) => err,
          )
          expect(metaOf(refusal as IamError<'IAM_ATTRIBUTES_INVALID'>, 'IAM_ATTRIBUTES_INVALID')).toMatchObject({
            reason,
          })
          expect(await a.getSubjectAttributes('user-1')).toEqual({ suspended: true })
        },
      )

      // A malformed row is refused on write, so no adapter has to decide what to do with it on read.
      it('refuses to save a policy whose rules are not an array', async () => {
        const a = await factory()
        const malformed = fromJson(JSON.stringify({ ...samplePolicy, rules: 'nope' }))
        await expect(a.savePolicy(malformed)).rejects.toThrow('IAM_VALIDATION_FAILED')
        expect(await a.getPolicy(samplePolicy.id)).toBeNull()
      })

      it('refuses to save a role whose permissions are not an array', async () => {
        const a = await factory()
        const malformed = fromJson(JSON.stringify({ ...sampleRole, permissions: 'nope' }))
        await expect(a.saveRole(malformed)).rejects.toThrow('IAM_VALIDATION_FAILED')
        expect(await a.getRole(sampleRole.id)).toBeNull()
      })
    })

    describe('ISubjectStore', () => {
      it('getSubjectRoles returns [] when no assignments', async () => {
        const a = await factory()
        expect(await a.getSubjectRoles('nobody')).toEqual([])
      })

      it('assignRole + getSubjectRoles returns the role', async () => {
        const a = await seeded(factory)
        await a.assignRole('user-1', 'editor')
        expect(await a.getSubjectRoles('user-1')).toEqual(['editor'])
      })

      it('revokeRole removes the assignment', async () => {
        const a = await seeded(factory)
        await a.assignRole('user-1', 'editor')
        await a.revokeRole('user-1', 'editor')
        expect(await a.getSubjectRoles('user-1')).toEqual([])
      })

      it('getSubjectRoles returns ONLY unscoped (global) roles', async () => {
        // Returning scoped roles too would make the same subject decide differently across backends.
        const a = await seeded(factory)
        await a.assignRole('user-1', 'viewer')
        await a.assignRole('user-1', 'editor', 'org-1')
        expect((await a.getSubjectRoles('user-1')).sort()).toEqual(['viewer'])
      })

      // Optional-method clauses are registered off the support matrix, not the instance, so the run has no skips.
      // Inside them, a missing method means the matrix is wrong, so it throws rather than asserting nothing.
      if (supports.getSubjectScopedRoles) {
        it('getSubjectScopedRoles returns ONLY scoped assignments', async () => {
          const a = await seeded(factory)
          const readScoped = a.getSubjectScopedRoles
          if (!readScoped) throw new Error(`${adapterName} is recorded as implementing getSubjectScopedRoles`)
          await a.assignRole('user-1', 'viewer')
          await a.assignRole('user-1', 'editor', 'org-1')
          const scoped = await readScoped.call(a, 'user-1')
          expect(scoped).toEqual([{ role: 'editor', scope: 'org-1' }])
        })
      }

      // SECURITY: the grant at `org-10` stays. A revoke that matched the scope by prefix lifted a ban there too.
      it('revokeRole with scope removes only the scoped assignment', async () => {
        const a = await seeded(factory)
        await a.assignRole('user-1', 'editor')
        await a.assignRole('user-1', 'editor', 'org-1')
        await a.assignRole('user-1', 'editor', PREFIXED.scope)
        await a.revokeRole('user-1', 'editor', 'org-1')
        expect(await a.getSubjectRoles('user-1')).toEqual(['editor'])
        if (supports.getSubjectScopedRoles) {
          expect(await requireScoped(a)('user-1')).toEqual([{ role: 'editor', scope: PREFIXED.scope }])
        }
      })

      // SECURITY: a revoke typed with another spelling of the role or the scope removed nothing and said nothing, so the
      // caller took the grant for gone while it kept answering. A revoke of nothing held under any spelling stays quiet.
      if (!opts.delegatesRevoke && !opts.foldsIds) {
        it('revokeRole under another spelling of a grant the subject holds refuses, and removes nothing', async () => {
          const a = await seeded(factory)
          await a.assignRole('user-1', 'editor', 'org-1')
          await a.assignRole('user-1', 'viewer')
          const revoke = (roleId: string, scope?: string, subjectId = 'user-1') =>
            a.revokeRole(subjectId, roleId, scope).then(
              () => 'removed or none',
              (err: unknown) => (hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : String(err)),
            )
          const collides = (name: string) => ({ name, reason: 'collides' })
          expect([
            await revoke('editor', 'Org-1'),
            await revoke('editor', 'org-1 '),
            await revoke('Editor', 'org-1'),
            await revoke('Editor'),
            await revoke('Viewer'),
            await revoke('editor', 'org-2'),
            await revoke('admin'),
            await revoke('editor', 'org-1', 'user-2'),
          ]).toEqual([
            collides('scope'),
            collides('scope'),
            collides('roleId'),
            collides('roleId'),
            collides('roleId'),
            'removed or none',
            'removed or none',
            'removed or none',
          ])
          expect(await a.getSubjectRoles('user-1')).toEqual(['viewer'])
          if (supports.getSubjectScopedRoles) {
            expect(await requireScoped(a)('user-1')).toEqual([{ role: 'editor', scope: 'org-1' }])
          }
        })
      }

      it('revokeRole without scope removes ALL matching assignments', async () => {
        const a = await seeded(factory)
        await a.assignRole('user-1', 'editor')
        await a.assignRole('user-1', 'editor', 'org-1')
        await a.assignRole('user-1', 'editor', 'org-2')
        await a.revokeRole('user-1', 'editor')
        expect(await a.getSubjectRoles('user-1')).toEqual([])
        if (supports.getSubjectScopedRoles) {
          expect(await requireScoped(a)('user-1')).toEqual([])
        }
      })

      // Adapter-level only: the engine falls back to a grant and a revoke, so `runEngineCapabilityCompliance` pins
      // these scenarios on all six.
      if (supports.updateAssignmentScope) {
        // A move must neither leave the old row nor lose the new one, and its boolean must be true to what happened.
        it('updateAssignmentScope moves a scoped assignment and reports that it did', async () => {
          const a = await seeded(factory)
          await a.assignRole('user-1', 'editor', 'org-1')

          expect(await requireMove(a)('user-1', 'editor', 'org-1', 'org-2')).toBe(true)
          if (supports.getSubjectScopedRoles) {
            // Exactly one row: the old scope is gone and no second grant sits beside the new one.
            expect(await requireScoped(a)('user-1')).toEqual([{ role: 'editor', scope: 'org-2' }])
          }
          expect(await a.getSubjectRoles('user-1')).toEqual([])
        })

        it('updateAssignmentScope reports false for an assignment that is not there', async () => {
          const a = await seeded(factory)

          expect(await requireMove(a)('user-1', 'editor', 'org-1', 'org-2')).toBe(false)
        })

        it('a false report is not a write - the move must not create the grant', async () => {
          // An upserting implementation would answer `false` and still grant `org-2`.
          const a = await seeded(factory)
          await requireMove(a)('user-1', 'editor', 'org-1', 'org-2')

          expect(await a.getSubjectRoles('user-1')).toEqual([])
          if (supports.getSubjectScopedRoles) expect(await requireScoped(a)('user-1')).toEqual([])
        })

        it('the from-scope has to match - a row in another scope is not moved', async () => {
          const a = await seeded(factory)
          await a.assignRole('user-1', 'editor', 'org-9')

          expect(await requireMove(a)('user-1', 'editor', 'org-1', 'org-2')).toBe(false)
          if (supports.getSubjectScopedRoles) {
            expect(await requireScoped(a)('user-1')).toEqual([{ role: 'editor', scope: 'org-9' }])
          }
        })

        it('the role has to match - another role in the same scope is not moved', async () => {
          const a = await seeded(factory)
          await a.assignRole('user-1', 'viewer', 'org-1')

          expect(await requireMove(a)('user-1', 'editor', 'org-1', 'org-2')).toBe(false)
          if (supports.getSubjectScopedRoles) {
            expect(await requireScoped(a)('user-1')).toEqual([{ role: 'viewer', scope: 'org-1' }])
          }
        })

        it('the subject has to match - another subject holding the same grant is untouched', async () => {
          const a = await seeded(factory)
          await a.assignRole('user-2', 'editor', 'org-1')

          expect(await requireMove(a)('user-1', 'editor', 'org-1', 'org-2')).toBe(false)
          if (supports.getSubjectScopedRoles) {
            expect(await requireScoped(a)('user-2')).toEqual([{ role: 'editor', scope: 'org-1' }])
          }
        })

        it('undefined as the to-scope promotes a scoped grant to a global one', async () => {
          // The widening direction: afterwards the subject holds the role everywhere, not only in `org-1`.
          const a = await seeded(factory)
          await a.assignRole('user-1', 'editor', 'org-1')

          expect(await requireMove(a)('user-1', 'editor', 'org-1', undefined)).toBe(true)
          expect(await a.getSubjectRoles('user-1')).toEqual(['editor'])
          if (supports.getSubjectScopedRoles) expect(await requireScoped(a)('user-1')).toEqual([])
        })

        it('undefined as the from-scope narrows a global grant into a scope', async () => {
          const a = await seeded(factory)
          await a.assignRole('user-1', 'editor')

          expect(await requireMove(a)('user-1', 'editor', undefined, 'org-1')).toBe(true)
          // The global grant must be gone, or the narrowing kept the broader access.
          expect(await a.getSubjectRoles('user-1')).toEqual([])
          if (supports.getSubjectScopedRoles) {
            expect(await requireScoped(a)('user-1')).toEqual([{ role: 'editor', scope: 'org-1' }])
          }
        })

        it('an unscoped row is not what a scoped move is looking for', async () => {
          // `undefined` and `'org-1'` are different rows; a from-scope of `org-1` must not match the global grant.
          const a = await seeded(factory)
          await a.assignRole('user-1', 'editor')

          expect(await requireMove(a)('user-1', 'editor', 'org-1', 'org-2')).toBe(false)
          expect(await a.getSubjectRoles('user-1')).toEqual(['editor'])
        })

        it('moving onto a scope the subject already holds does not leave two rows', async () => {
          // A merge, not a refusal, but a duplicate `org-2` row would survive a later single revoke.
          const a = await seeded(factory)
          await a.assignRole('user-1', 'editor', 'org-1')
          await a.assignRole('user-1', 'editor', 'org-2')

          await requireMove(a)('user-1', 'editor', 'org-1', 'org-2')
          if (supports.getSubjectScopedRoles) {
            expect(await requireScoped(a)('user-1')).toEqual([{ role: 'editor', scope: 'org-2' }])
          }
        })

        it('moving a grant to the scope it already has keeps it, and reports true', async () => {
          // The row at the target is the grant itself, so dropping it as a conflict would take the grant away.
          const a = await seeded(factory)
          await a.assignRole('user-1', 'editor', 'org-1')
          await a.assignRole('user-1', 'viewer')

          expect([
            await requireMove(a)('user-1', 'editor', 'org-1', 'org-1'),
            await requireMove(a)('user-1', 'viewer', undefined, undefined),
          ]).toEqual([true, true])
          expect(await a.getSubjectRoles('user-1')).toEqual(['viewer'])
          if (supports.getSubjectScopedRoles) {
            expect(await requireScoped(a)('user-1')).toEqual([{ role: 'editor', scope: 'org-1' }])
          }
        })

        it('moving a grant to a scope that differs from its own only in case keeps it, under the new case', async () => {
          // A scope column that ignores case finds the grant itself at the target, which must not be dropped as a
          // grant already held there.
          const a = await seeded(factory)
          await a.assignRole('user-1', 'editor', 'org-1')

          expect(await requireMove(a)('user-1', 'editor', 'org-1', 'ORG-1')).toBe(true)
          if (supports.getSubjectScopedRoles) {
            expect(await requireScoped(a)('user-1')).toEqual([{ role: 'editor', scope: 'ORG-1' }])
          }
        })

        // SECURITY: a move keeps the grant's window and attributes. A move written as a delete and an insert of the bare
        // triple made an ended grant live again at its new scope, and a ban not yet begun live at once.
        it.each(WINDOWS_NOT_LIVE)(
          'updateAssignmentScope keeps %s, so the moved grant is still not live',
          async (_window, field, options) => {
            const a = await seeded(factory)
            const refusal = await a.assignRole('user-1', 'editor', 'org-1', options()).then(
              () => null,
              (err: unknown) => err,
            )
            if (refusal !== null) {
              expect(assignOptionFields(refusal)).toContain(field)
              return
            }
            await requireMove(a)('user-1', 'editor', 'org-1', 'org-2')
            expect(await a.getSubjectRoles('user-1')).toEqual([])
            if (supports.getSubjectScopedRoles) expect(await requireScoped(a)('user-1')).toEqual([])
          },
        )

        it('updateAssignmentScope keeps the end and the attributes of the grant it moves', async () => {
          const a = await seeded(factory)
          const expiresAt = wholeSecondFromNow(3_600_000)
          const attributes = { tier: 'gold' }
          const refusal = await a.assignRole('user-1', 'editor', 'org-1', { attributes, expiresAt }).then(
            () => null,
            (err: unknown) => err,
          )
          if (refusal !== null) {
            expect(assignOptionFields(refusal)?.some((f) => f === 'attributes' || f === 'expiresAt')).toBe(true)
            return
          }
          expect(await requireMove(a)('user-1', 'editor', 'org-1', 'org-2')).toBe(true)
          if (supports.getSubjectScopedRoles) {
            expect(await requireScoped(a)('user-1')).toEqual([{ attributes, role: 'editor', scope: 'org-2' }])
          }
          // The moved grant still ends when it did, where the adapter answers its bounds.
          if (supports.getSubjectGrantBoundary) {
            expect(await a.getSubjectGrantBoundary?.('user-1')).toBe(expiresAt.getTime())
          }
        })
      }

      // Batch writes only optimise the per-row loop, so the engine suite pins the behaviour where they are absent.
      if (supports.assignRoleMany) {
        // Same rows as the loop, and any returned index names a write that actually happened, credited once.
        it('assignRoleMany stores the same rows the loop would have', async () => {
          const a = await seeded(factory)
          const assignMany = a.assignRoleMany
          if (!assignMany) throw new Error(`${adapterName} is recorded as implementing assignRoleMany`)

          const written = await assignMany.call(a, [
            { roleId: 'editor', subjectId: 'user-1' },
            { roleId: 'viewer', scope: 'org-1', subjectId: 'user-1' },
            { roleId: 'editor', subjectId: 'user-2' },
          ])

          expect((await a.getSubjectRoles('user-1')).sort()).toEqual(['editor'])
          expect(await a.getSubjectRoles('user-2')).toEqual(['editor'])
          if (supports.getSubjectScopedRoles) {
            expect(await requireScoped(a)('user-1')).toEqual([{ role: 'viewer', scope: 'org-1' }])
          }
          // `null` is an honest "the driver cannot say"; indices must be real.
          if (written !== null) expect(written.every((i) => Number.isInteger(i) && i >= 0 && i < 3)).toBe(true)
        })

        it('assignRoleMany does not credit a write for a grant that was already there', async () => {
          const a = await seeded(factory)
          const assignMany = a.assignRoleMany
          if (!assignMany) throw new Error(`${adapterName} is recorded as implementing assignRoleMany`)
          await a.assignRole('user-1', 'editor')

          const written = await assignMany.call(a, [{ roleId: 'editor', subjectId: 'user-1' }])
          if (written !== null) expect(written).toEqual([])
          // Either way the grant is held exactly once.
          expect(await a.getSubjectRoles('user-1')).toEqual(['editor'])
        })

        // SECURITY: a grant of a role that is not stored would apply once someone creates a role under that id.
        it('assignRoleMany refuses a batch that names a role that is not stored, and grants none of it', async () => {
          const a = await seeded(factory)
          const assignMany = a.assignRoleMany
          if (!assignMany) throw new Error(`${adapterName} is recorded as implementing assignRoleMany`)

          const batch = [
            { roleId: 'editor', subjectId: 'user-1' },
            { roleId: 'no-such-role', subjectId: 'user-1' },
          ]
          await expect(assignMany.call(a, batch)).rejects.toThrow('IAM_ROLE_NOT_FOUND')
          expect(await a.getSubjectRoles('user-1')).toEqual([])
        })

        // SECURITY: each row's options are honoured, or the batch refused by name, as `assignRole`'s are. A set-based
        // insert of the bare triple made an ended grant live, and a grant not yet begun live at once, on a store that
        // keeps windows and on one that refuses them alike.
        it.each(optionRows)(
          'assignRoleMany honours %s on a row, or refuses the batch by name',
          async (_label, field, scope, options, held) => {
            const a = await seeded(factory)
            const assignMany = a.assignRoleMany
            if (!assignMany) throw new Error(`${adapterName} is recorded as implementing assignRoleMany`)

            const refusal = await assignMany
              .call(a, [
                { roleId: 'viewer', subjectId: 'user-2' },
                { opts: options(), roleId: 'editor', scope, subjectId: 'user-1' },
              ])
              .then(
                () => null,
                (err: unknown) => err,
              )
            if (refusal !== null) expect(assignOptionFields(refusal)).toContain(field)
            // Refused, the whole batch is: the plain row too.
            expect([await a.getSubjectRoles('user-2'), await heldWhere(a, 'user-1', scope)]).toEqual(
              refusal !== null ? [[], []] : [['viewer'], held],
            )
          },
        )

        it('assignRoleMany credits a duplicated row once, not twice', async () => {
          // Two rows, one write: at most one index may name it (`creditWrites` credits the first).
          const a = await seeded(factory)
          const assignMany = a.assignRoleMany
          if (!assignMany) throw new Error(`${adapterName} is recorded as implementing assignRoleMany`)

          const written = await assignMany.call(a, [
            { roleId: 'editor', subjectId: 'user-1' },
            { roleId: 'editor', subjectId: 'user-1' },
          ])
          if (written !== null) expect(written.length).toBeLessThanOrEqual(1)
          expect(await a.getSubjectRoles('user-1')).toEqual(['editor'])
        })
      }

      if (supports.revokeRoleMany) {
        // SECURITY: a row with no scope takes the role at every scope, as `revokeRole` does. A set-based delete that
        // matched the row's scope as a value took only the unscoped grant, so offboarding left every org grant.
        it('revokeRoleMany removes the same rows the loop would have', async () => {
          const a = await seeded(factory)
          const revokeMany = a.revokeRoleMany
          if (!revokeMany) throw new Error(`${adapterName} is recorded as implementing revokeRoleMany`)
          await a.assignRole('user-1', 'editor')
          await a.assignRole('user-1', 'editor', 'org-1')
          await a.assignRole('user-1', 'viewer', 'org-1')
          await a.assignRole('user-2', 'editor')

          await revokeMany.call(a, [
            { roleId: 'editor', subjectId: 'user-1' },
            { roleId: 'viewer', scope: 'org-1', subjectId: 'user-1' },
          ])

          expect(await a.getSubjectRoles('user-1')).toEqual([])
          if (supports.getSubjectScopedRoles) expect(await requireScoped(a)('user-1')).toEqual([])
          // The row nobody asked about survives - a batch revoke is not a purge.
          expect(await a.getSubjectRoles('user-2')).toEqual(['editor'])
        })

        it('revokeRoleMany does not credit a write for a grant that was not there', async () => {
          const a = await seeded(factory)
          const revokeMany = a.revokeRoleMany
          if (!revokeMany) throw new Error(`${adapterName} is recorded as implementing revokeRoleMany`)

          const removed = await revokeMany.call(a, [{ roleId: 'editor', subjectId: 'user-1' }])
          if (removed !== null) expect(removed).toEqual([])
        })
      }

      it('getSubjectAttributes returns {} when none recorded', async () => {
        const a = await factory()
        expect(await a.getSubjectAttributes('nobody')).toEqual({})
      })

      it('setSubjectAttributes merges (does not replace)', async () => {
        const a = await factory()
        await a.setSubjectAttributes('user-1', { team: 'A' })
        await a.setSubjectAttributes('user-1', { plan: 'pro' })
        expect(await a.getSubjectAttributes('user-1')).toEqual({ team: 'A', plan: 'pro' })
      })

      it('setSubjectAttributes overwrites existing key on second call', async () => {
        const a = await factory()
        await a.setSubjectAttributes('user-1', { team: 'A' })
        await a.setSubjectAttributes('user-1', { team: 'B' })
        expect((await a.getSubjectAttributes('user-1')).team).toBe('B')
      })

      // SECURITY: the merge is shallow, so a list or a record is one value, replaced whole. A deep merge, as lodash
      // `merge` or a dotted MongoDB `$set` path makes, kept `admin` in the list after the write that took it out.
      it('setSubjectAttributes replaces a list or a record whole, never merging into it', async () => {
        const a = await factory()
        await a.setSubjectAttributes('user-1', { groups: ['staff', 'admin'], limits: { exports: 5, seats: 2 } })
        await a.setSubjectAttributes('user-1', { groups: ['staff'] })
        await a.setSubjectAttributes('user-1', { limits: { seats: 1 } })
        expect(await a.getSubjectAttributes('user-1')).toEqual({ groups: ['staff'], limits: { seats: 1 } })
      })

      // SECURITY: `user-10` begins with `user-1`. A read that matched the subject by prefix handed one the other's grants.
      it('assignments are isolated per subject', async () => {
        const a = await seeded(factory)
        await a.assignRole('user-1', 'editor')
        await a.assignRole(PREFIXED.subject, 'viewer')
        await a.assignRole(PREFIXED.subject, 'editor', 'org-1')
        expect((await a.getSubjectRoles('user-1')).sort()).toEqual(['editor'])
        expect((await a.getSubjectRoles(PREFIXED.subject)).sort()).toEqual(['viewer'])
        if (supports.getSubjectScopedRoles) {
          expect(await requireScoped(a)('user-1')).toEqual([])
          expect(await requireScoped(a)(PREFIXED.subject)).toEqual([{ role: 'editor', scope: 'org-1' }])
        }
      })

      it('attributes are isolated per subject', async () => {
        const a = await factory()
        await a.setSubjectAttributes('user-1', { team: 'A' })
        await a.setSubjectAttributes(PREFIXED.subject, { plan: 'pro', team: 'B' })
        expect(await a.getSubjectAttributes('user-1')).toEqual({ team: 'A' })
        expect(await a.getSubjectAttributes(PREFIXED.subject)).toEqual({ plan: 'pro', team: 'B' })
      })
    })

    const { failingStore } = opts
    if (failingStore) {
      describe('a store that fails', () => {
        const writes = STORE_WRITES.filter((w) => {
          const declared = OPTIONAL_WRITES[w]
          return declared === undefined || supports[declared]
        })
        it.each(writes)('%s rejects when the store fails it, and resolves when it does not', async (write) => {
          const { setUp, write: call } = WRITE_CALLS[write]
          const outcome = async (a: AnyAdapter): Promise<'resolved' | 'rejected'> => {
            if (typeof a[write] !== 'function') throw new Error(`${adapterName} is recorded as implementing ${write}`)
            await setUp(a)
            return Promise.resolve()
              .then(() => call(a))
              .then(
                () => 'resolved',
                () => 'rejected',
              )
          }
          expect([await outcome(await factory()), await outcome(await failingStore(write))]).toEqual([
            'resolved',
            'rejected',
          ])
        })
      })
    }
  })
}
