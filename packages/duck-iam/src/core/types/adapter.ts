import type { AccessControl, IamPrimitives, IamRequest } from '.'
/**
 * The storage contract every adapter implements, plus the types its methods exchange. Type-only.
 * Optional members are capabilities: the engine falls back when an adapter omits one.
 * SECURITY: every write throws when the store fails it. The engine takes a write that resolves as done: it clears its
 * caches and sends the mutation event, so a revoke that swallowed the error reported a grant gone that still granted.
 */
export namespace IamAdapter {
  /**
   * Read-time cancellation; the engine aborts it on `adapterTimeoutMs`.
   * INFO: only `IamHttpAdapter` honours it. The engine's timeout race releases the caller either way.
   */
  export interface IReadOptions {
    readonly signal?: AbortSignal
  }

  /**
   * `onPolicyError` shape for adapter configs: called with the adapter tag and the id of a row it could not read.
   * See {@link AccessControl.PolicyErrorHandler} for all three shapes.
   */
  export type RowErrorHandler<TAdapter extends string> = (err: Error, ctx: { adapter: TAdapter; rowId: string }) => void

  /** One `(subject, role, scope)` triple: the unit every batch role write takes. */
  export interface ITripleRow<TRole extends string = string, TScope extends string = string> {
    readonly subjectId: string
    readonly roleId: TRole
    readonly scope?: TScope
  }

  /**
   * A triple plus the per-grant extras {@link ISubjectStore.assignRole} accepts.
   * NOTE: the window and the attributes go under `opts`. Beside the triple, as a row read from a grants table holds
   * them, no adapter reads them, and the grant is written permanent and with no attributes.
   */
  export interface IAssignRow<TRole extends string = string, TScope extends string = string>
    extends ITripleRow<TRole, TScope> {
    readonly opts?: IAssignOptions
  }

  /** A triple plus the per-revoke extras {@link ISubjectStore.revokeRole} accepts. */
  export interface IRevokeRow<TRole extends string = string, TScope extends string = string>
    extends ITripleRow<TRole, TScope> {
    readonly opts?: IRevokeOptions
  }

  /**
   * The signal of a write: aborted when its caller gave up on it, the engine at `adapterTimeoutMs` or the caller's own
   * `opts.signal`. An adapter that can still hold the write back should honour it, sending nothing once it aborted.
   * `IamHttpAdapter` does: it sends no request whose signal aborted, a `headers()` still pending included. A request
   * already sent runs on under its own timeout, so the engine still hears when it lands, and a caller's abort is not
   * counted as a server failure. The other shipped adapters ignore it, and so may yours: a write already in the store's
   * hands cannot be called back.
   * SECURITY: a write the engine reported as timed out could still be sent, and land after a later revoke of the same
   * grant. Since 6.1.0.
   */
  export interface IWriteOptions {
    readonly signal?: AbortSignal
  }

  /**
   * Optional extras for {@link ISubjectStore.assignRole}: temporal bounds,
   * per-grant attributes, and who is making the grant.
   */
  export interface IAssignOptions extends IWriteOptions {
    readonly startsAt?: Date
    readonly expiresAt?: Date
    readonly attributes?: IamPrimitives.Attributes
    /**
     * Who is making this grant: fills `created_by` where the schema has it, and rides on the `role.assigned` event.
     * NOTE: unlike the other fields, an adapter that cannot store it does not throw (see `ASSIGN_OPTION_FIELDS`).
     */
    readonly actor?: string
  }

  /**
   * Of the ids handed to {@link IAdapter.idsKeptAsOne}, the first one the store keeps as one with another: `with` is the
   * index of an earlier one of them, or `'stored'` for a row stored under another spelling of it.
   */
  export interface IIdsKeptAsOne {
    readonly index: number
    readonly with: number | 'stored'
  }

  /**
   * Names who is performing a write; fills `created_by` / `updated_by` where the schema has them.
   * Adapters without those columns ignore it, since the mutation event carries the actor anyway.
   */
  export interface IActorOptions extends IWriteOptions {
    readonly actor?: string
  }

  /** Extras for {@link ISubjectStore.revokeRole}; the row is deleted, so `actor` mainly feeds `role.revoked`. */
  export interface IRevokeOptions extends IActorOptions {}

  /**
   * Storage interface for ABAC policies.
   *
   * @template TAction   - Union of valid action strings.
   * @template TResource - Union of valid resource strings.
   * @template TRole     - Union of valid role IDs (target roles).
   */
  export interface IPolicyStore<
    TAction extends string = string,
    TResource extends string = string,
    TRole extends string = string,
  > {
    /**
     * Returns every stored policy. Called by the engine on cache miss.
     * SECURITY: every one, read past any page or row cap of the driver, such as the 1,000 rows PostgREST answers by
     * default. A policy left out is a deny dropped, with no error.
     */
    listPolicies(opts?: IReadOptions): Promise<AccessControl.IPolicy<TAction, TResource, TRole>[]>
    /** Returns a single policy by ID, or `null` if not found. */
    getPolicy(id: string, opts?: IReadOptions): Promise<AccessControl.IPolicy<TAction, TResource, TRole> | null>
    /**
     * Upsert keyed on `policy.id`: a second save replaces the whole row, its rules too, so a rule the new row leaves out
     * is gone. A rule id is the policy's own, and two policies may hold the same one.
     * Engine invalidates its policy cache after this call.
     * `opts.actor` fills `created_by` on first write and `updated_by` after, where the schema has them.
     */
    savePolicy(policy: AccessControl.IPolicy<TAction, TResource, TRole>, opts?: IActorOptions): Promise<void>
    /** Engine invalidates its policy cache after this call. `opts.signal`: see {@link IWriteOptions}. */
    deletePolicy(id: string, opts?: IWriteOptions): Promise<void>
  }

  /**
   * Storage interface for RBAC roles.
   *
   * @template TAction   - Union of valid action strings.
   * @template TResource - Union of valid resource strings.
   * @template TRole     - Union of valid role IDs.
   * @template TScope    - Union of valid scope strings.
   */
  export interface IRoleStore<
    TAction extends string = string,
    TResource extends string = string,
    TRole extends string = string,
    TScope extends string = string,
  > {
    /**
     * Returns every stored role, read past any page or row cap of the driver, as {@link IPolicyStore.listPolicies}
     * does; a deleted role is listed no more. Called by the engine on cache miss.
     */
    listRoles(opts?: IReadOptions): Promise<AccessControl.IRole<TAction, TResource, TRole, TScope>[]>
    /** Returns a single role by ID, or `null` if not found. */
    getRole(id: string, opts?: IReadOptions): Promise<AccessControl.IRole<TAction, TResource, TRole, TScope> | null>
    /**
     * Upsert keyed on `role.id`: a second save replaces the whole row, its permissions and `inherits` too.
     * Engine invalidates its role cache after this call.
     */
    saveRole(role: AccessControl.IRole<TAction, TResource, TRole, TScope>, opts?: IActorOptions): Promise<void>
    /**
     * Removes the role, every grant that named it at every scope, and its id from every other role's `inherits`. Engine
     * invalidates its role cache after this call.
     * SECURITY: the cascade is contract, and the grants are deleted, not only left out of the reads, as a join on the
     * roles table would. A leftover grant comes back to life if a role is saved again under the same id.
     * `opts.signal`: see {@link IWriteOptions}.
     */
    deleteRole(id: string, opts?: IWriteOptions): Promise<void>
  }

  /**
   * Storage interface for subject (user) data: role assignments and attributes.
   *
   * @template TRole  - Union of valid role IDs.
   * @template TScope - Union of valid scope strings.
   */
  export interface ISubjectStore<TRole extends string = string, TScope extends string = string> {
    /**
     * Returns the subject's GLOBAL (unscoped) role IDs, of the grants live at a clock read before the query: from
     * `startsAt`, inclusive, to `expiresAt`, exclusive.
     * SECURITY: never collapse scoped assignments into this list; surface them via {@link IamAdapter.ISubjectStore.getSubjectScopedRoles}.
     */
    getSubjectRoles(subjectId: string, opts?: IReadOptions): Promise<TRole[]>
    /**
     * Scoped role assignments, each with the attributes stored on its grant. Optional - only when multi-tenant scoped
     * roles are in use.
     * SECURITY: only the grants live at a clock read before the query, as {@link ISubjectStore.getSubjectRoles}
     * answers. The engine reads no window off an entry, so an ended scoped grant answered here keeps granting.
     */
    getSubjectScopedRoles?(subjectId: string, opts?: IReadOptions): Promise<IamRequest.IScopedRole<TRole, TScope>[]>
    /**
     * Assigns a role to a subject, optionally within a scope.
     * SECURITY: throws if `opts` cannot be stored (a bounded grant must not become permanent) or the role is unknown.
     */
    assignRole(subjectId: string, roleId: TRole, scope?: TScope, opts?: IAssignOptions): Promise<void>
    /**
     * Revokes a role at `scope`, or with no `scope` at every scope. `opts.actor` is advisory; see {@link IRevokeOptions}.
     * SECURITY: with no `scope`, every grant of the role goes, the scoped ones too, not the unscoped grant alone. The
     * admin router's revoke and an offboarding pass no scope to mean everywhere, and an adapter that took only the
     * unscoped row left every org grant granting. No form removes the unscoped grant alone. It resolves with nothing, so
     * it cannot say whether a grant was there; {@link ISubjectStore.revokeRoleMany} reports which rows it removed.
     * A revoke of a grant held under no spelling resolves and removes nothing. One that names no grant held while the
     * subject holds one under another spelling of the role or the scope (`Org-1` or `org-1 ` for `org-1`, `Editor` for
     * `editor`) should throw `IAM_ENGINE_PARAM_INVALID` with `reason: 'collides'` and remove nothing, as every shipped
     * adapter with a store of its own does (`iamRefuseRevokeOfOtherSpelling`); a store whose comparison takes the two
     * for one removes the grant instead. Up to 6.0.0 such a revoke resolved, so the caller took the grant for gone.
     */
    revokeRole(subjectId: string, roleId: TRole, scope?: TScope, opts?: IRevokeOptions): Promise<void>
    /**
     * Moves a `(subjectId, roleId, fromScope)` assignment to `toScope` in one write, keeping its `startsAt`, `expiresAt`
     * and attributes. An adapter with no in-place update omits it: the engine grants at the new scope, then revokes at
     * the old one.
     * SECURITY: the move must be all or nothing to a reader, as one statement or one transaction is: a check during it
     * sees the grant at one scope, never at neither. An adapter that cannot promise that leaves the method out.
     * When the subject already holds the role at `toScope` on the same terms, the source row goes and the held one
     * stays; on other terms, it throws `IAM_ASSIGN_GRANT_HELD` and writes nothing. `''` and `'*'` as `toScope` throw
     * `IAM_SCOPE_INVALID`.
     * SECURITY: `false` means no row was moved or deleted, judged by what the write touched, not by a read before it,
     * and the engine then writes nothing and sends no event. An adapter that cannot find the row, such as one that
     * cannot tell an unscoped row from a scoped one, throws: `false` there tells the engine the grant is not held, and
     * the move is reported applied while the grant stays where it was.
     */
    updateAssignmentScope?(
      subjectId: string,
      roleId: TRole,
      fromScope: TScope | undefined,
      toScope: TScope | undefined,
      actor?: string,
    ): Promise<boolean>
    /**
     * Set-based assign in one statement; the admin loops {@link IamAdapter.ISubjectStore.assignRole} when absent.
     * Returns indices into `rows` of the rows actually written, or `null` when the driver cannot say.
     * NOTE: take indices from `RETURNING`, never an extra read; credit each write once, as `creditWrites` does.
     * SECURITY: the engine takes a batch method as all or nothing to a reader, and writes through it a batch that gives
     * one subject more than one role, which it refuses to write row by row outside a transaction. A batch in more than
     * one statement runs in one transaction of the adapter's own. An adapter that cannot promise that, on some driver
     * or for some batch, leaves the method out, or refuses such a batch itself with `IAM_ENGINE_BATCH_NOT_ATOMIC`, so
     * a check never sees a grant without the ban beside it.
     */
    assignRoleMany?(rows: readonly IAssignRow<TRole, TScope>[]): Promise<readonly number[] | null>
    /**
     * Set-based revoke; returns the indices of the rows that removed a grant, as
     * {@link IamAdapter.ISubjectStore.assignRoleMany} does, and all or nothing to a reader as it is.
     * SECURITY: a row with no `scope` removes the role at every scope, as {@link ISubjectStore.revokeRole} does. A
     * delete that matched the row's scope as a value took the unscoped grant alone and left every org grant.
     */
    revokeRoleMany?(rows: readonly IRevokeRow<TRole, TScope>[]): Promise<readonly number[] | null>
    /**
     * `false` declares that no grant this store holds has a `startsAt` or an `expiresAt`. With no
     * `updateAssignmentScope`, the engine moves a grant as a grant and a revoke, which would drop a window, so it moves
     * one only when `getSubjectGrantBoundary` answers none ahead, or, with no such method, when this is `false`.
     */
    readonly storesGrantWindows?: boolean
    /**
     * Epoch ms of the earliest `startsAt` / `expiresAt` among the subject's grants that is ahead of a clock read before
     * the query, or one that passed shortly before it (Drizzle names one up to a second old), or `null` when none. The
     * roles read runs beside this one, and a grant that ended between the two clocks was live to that read.
     * SECURITY: the engine caps the subject's cache entry there, so a grant stops granting when it expires. A bound
     * already past caches nothing.
     */
    getSubjectGrantBoundary?(subjectId: string, opts?: IReadOptions): Promise<number | null>
    /** Returns the attribute bag for a subject. */
    getSubjectAttributes(subjectId: string, opts?: IReadOptions): Promise<IamPrimitives.Attributes>
    /**
     * Shallow-merges `attrs` into the subject's bag: each key's value replaces the stored one whole, a list or a record
     * too, `null` clears a key, and keys absent from `attrs` must be kept.
     * `opts.actor` fills the provenance columns where the schema has them.
     */
    setSubjectAttributes(subjectId: string, attrs: IamPrimitives.Attributes, opts?: IActorOptions): Promise<void>
  }

  /**
   * Combined storage interface: policies + roles + subjects.
   * Expected by the `IamEngine` constructor via `IamEngineTypes.IConfig.adapter`.
   *
   * @template TAction   - Union of valid action strings.
   * @template TResource - Union of valid resource strings.
   * @template TRole     - Union of valid role IDs.
   * @template TScope    - Union of valid scope strings.
   */
  export interface IAdapter<
    TAction extends string = string,
    TResource extends string = string,
    TRole extends string = string,
    TScope extends string = string,
  > extends IPolicyStore<TAction, TResource, TRole>,
      IRoleStore<TAction, TResource, TRole, TScope>,
      ISubjectStore<TRole, TScope> {
    /**
     * Re-binds this adapter to a driver client, typically a transaction handle; the client is opaque to duck-iam.
     * When omitted, `IamEngine.withTransaction` throws rather than leave writes outside the caller's transaction.
     */
    withClient?(client: unknown): IAdapter<TAction, TResource, TRole, TScope>
    /**
     * Throws, as `savePolicy`, `saveRole`, `deletePolicy` or `deleteRole` would, for an id this adapter cannot write.
     * `engine.admin.import` asks it of every id it would write or delete, before its first write, and awaits it, so
     * such an id cannot stop the import halfway. An adapter that can write any id the validator takes omits it.
     */
    assertWritableId?(kind: 'policy' | 'role', id: string): void | Promise<void>
    /**
     * Throws, as `savePolicy` or `saveRole` would with `opts`, for a row this adapter cannot keep as it is, such as a
     * name or an actor longer than its column. `engine.admin.import` asks it of every row it would write, with the
     * import's actor, before its first write, and awaits it. An adapter that can keep every row the validator takes
     * omits it.
     */
    assertWritableRow?(
      kind: 'policy' | 'role',
      row: AccessControl.IPolicy<TAction, TResource, TRole> | AccessControl.IRole<TAction, TResource, TRole, TScope>,
      opts?: IActorOptions,
    ): void | Promise<void>
    /**
     * Throws, as `assignRole` would, for a grant this adapter cannot write, such as one the HTTP adapter could not send
     * the revoke for. The engine asks it, and awaits it, of every row of a grant batch it writes one `assignRole` at a
     * time, and of both ends of a scope move it makes as a grant and a revoke, before the first write.
     * SECURITY: refused after the move's revoke, the grant was gone, a ban with it, and a refused old grant could not be
     * put back. An adapter that can write every grant the engine takes omits it.
     */
    assertWritableGrant?(subjectId: string, roleId: TRole, scope?: TScope, opts?: IAssignOptions): void | Promise<void>
    /**
     * Of `ids`, the policy or role ids an import writes, each once, the first the store keeps as one with another, as
     * `admin` and `ADMIN` on a column that ignores case: an earlier one of `ids`, or a row stored under another spelling.
     * `undefined` when it keeps each apart. A save refuses such an id, so the import stopped there with the rows before
     * it written. `engine.admin.import` asks it of the policies and then the roles before its first write, and refuses
     * with `IAM_ENGINE_PARAM_INVALID` (`reason: 'collides'`) naming both rows. An adapter whose ids compare exactly
     * omits it.
     */
    idsKeptAsOne?(kind: 'policy' | 'role', ids: readonly string[]): Promise<IIdsKeptAsOne | undefined>
  }
}
