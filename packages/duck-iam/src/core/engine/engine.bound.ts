import { throwIamError } from '../errors'
import type { Explain } from '../explain'
import { createPending, type Pending } from '../pending'
import type { IFlushTarget } from '../pending/pending'
import type { AccessControl, IamAdapter, IamClient, IamRequest } from '../types'
import type { IamEngine as IamEngineImpl } from './engine'
import { DEFAULT_HOOK_TIMEOUT_MS, safeHookCall } from './engine.hooks'
import { createAdmin, rowCapsOf } from './engine.libs'
import type { IamEngineTypes } from './engine.types'

/** The transaction-bound view of an {@link IamEngineImpl}. */
export namespace Bound {
  /**
   * Writes go through `admin`, the unbound engine's write interface; reads are served from transaction-local caches.
   * Read methods are declared explicitly, not spread, so this surface stays reviewable against the unbound one.
   */
  export interface IamEngine<
    TAction extends string = string,
    TResource extends string = string,
    TRole extends string = string,
    TScope extends string = string,
    TMode extends AccessControl.Mode = 'production',
  > {
    /** The write surface, identical to `engine.admin` but bound to the transaction. */
    readonly admin: IamEngineTypes.IAdmin<TAction, TResource, TRole, TScope>
    /** The transaction-local engine backing the reads. Reach for it only for methods not re-exposed here. */
    readonly engine: IamEngineImpl<TAction, TResource, TRole, TScope, TMode>
    /** Cache invalidations withheld until the caller's transaction commits. */
    readonly pending: Pending.Effects<TRole, TScope>

    authorize(request: IamRequest.IAccessRequest<TAction, TResource, TScope>): Promise<AccessControl.ModeResult<TMode>>
    can(
      subjectId: string,
      action: TAction,
      resource: IamRequest.IResource<TResource>,
      environment?: IamRequest.IEnvironment,
      scope?: TScope,
    ): Promise<boolean>
    check(
      subjectId: string,
      action: TAction,
      resource: IamRequest.IResource<TResource>,
      environment?: IamRequest.IEnvironment,
      scope?: TScope,
    ): Promise<AccessControl.ModeResult<TMode>>
    /** Mirrors the unbound `explain`, including its constraint that the receiver is not typed production. */
    explain<TSelf extends IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>>(
      this: TSelf & (TSelf extends IamEngine<any, any, any, any, 'production'> ? never : unknown),
      subjectId: string,
      action: TAction,
      resource: IamRequest.IResource<TResource>,
      environment?: IamRequest.IEnvironment,
      scope?: TScope,
    ): Promise<Explain.IResult>
    getEffectiveRoles(subjectId: string, scope?: TScope): Promise<readonly TRole[]>
    permissions(
      subjectId: string,
      checks: readonly IamClient.IPermissionCheck<TAction, TResource, TScope>[],
      environment?: IamRequest.IEnvironment,
      opts?: { telemetry?: boolean },
    ): Promise<AccessControl.ModePermissionMap<TMode, TAction, TResource, TScope>>
  }
}

/** What a transaction's invalidations do to the shared engine it came from. */
export interface ISharedTarget<TRole extends string = string> {
  /** After the commit: clear and tell the peers, resolving once every publish has, and rejecting when one failed. */
  readonly committed: IFlushTarget<TRole>
  /** After a rollback: clear in this process alone, as no peer read on the transaction's connection. */
  readonly rolledBack: Pending.ICacheSink<TRole>
}

/** One sink that calls `a`, then `b`. */
function bothSinks<TRole extends string>(
  a: Pending.ICacheSink<TRole>,
  b: Pending.ICacheSink<TRole>,
): Pending.ICacheSink<TRole> {
  return {
    invalidatePolicies: () => {
      a.invalidatePolicies()
      b.invalidatePolicies()
    },
    invalidateRoles: (roleId) => {
      a.invalidateRoles(roleId)
      b.invalidateRoles(roleId)
    },
    invalidateSubject: (subjectId) => {
      a.invalidateSubject(subjectId)
      b.invalidateSubject(subjectId)
    },
  }
}

/**
 * Builds the bound view over a private engine with the transaction-bound adapter and fresh caches.
 * NOTE: caches of its own, so what it reads of the uncommitted writes never enters the shared ones.
 * `enclosing` is the write sink of the transaction this one is nested in, which each write here also reaches.
 */
export function buildBoundEngine<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
  TMode extends AccessControl.Mode,
>(
  shared: ISharedTarget<TRole>,
  boundAdapter: IamAdapter.IAdapter<TAction, TResource, TRole, TScope>,
  config: IamEngineTypes.IConfig<TAction, TResource, TRole, TScope, TMode>,
  makeEngine: (
    cfg: IamEngineTypes.IConfig<TAction, TResource, TRole, TScope, TMode>,
  ) => IamEngineImpl<TAction, TResource, TRole, TScope, TMode>,
  enclosing?: Pending.ICacheSink<TRole>,
): Bound.IamEngine<TAction, TResource, TRole, TScope, TMode> {
  // Drop the invalidator: never broadcast mid-transaction, nor leak a subscription per transaction.
  // Buffered invalidations broadcast through the parent on flush, after commit.
  const { invalidator: _dropped, ...rest } = config
  const local = makeEngine({ ...rest, adapter: boundAdapter })

  // Mutation events buffer with the invalidations and drain on flush, so a rolled-back transaction emits nothing.
  const onMutation = config.hooks?.onMutation
  const hookTimeoutMs = config.hookTimeoutMs ?? DEFAULT_HOOK_TIMEOUT_MS
  const { cache, mutations, pending } = createPending<TRole, TScope>(
    shared.committed,
    onMutation === undefined
      ? undefined
      : (event) => safeHookCall(() => onMutation(event), 'onMutation', hookTimeoutMs),
    // SECURITY: a nested transaction's rollback also clears the outer view, which may have read its rows.
    enclosing === undefined ? shared.rolledBack : bothSinks(shared.rolledBack, enclosing),
  )

  // Two sinks per write: local caches drop at once for read-after-write; shared caches learn on flush.
  // `broadcast: false` states the intent, though the local engine has no invalidator anyway.
  // SECURITY: a nested transaction's write also reaches the outer one, its view and its buffer, so the outer flush
  // after the commit clears the shared caches for it, whether or not the nested one was flushed.
  const sink: Pending.ICacheSink<TRole> = {
    invalidatePolicies: () => {
      local.cache.invalidatePolicies({ broadcast: false })
      cache.invalidatePolicies()
      enclosing?.invalidatePolicies()
    },
    invalidateRoles: (roleId?: TRole) => {
      local.cache.invalidateRoles(roleId, { broadcast: false })
      cache.invalidateRoles(roleId)
      enclosing?.invalidateRoles(roleId)
    },
    invalidateSubject: (subjectId: string) => {
      local.cache.invalidateSubject(subjectId, { broadcast: false })
      cache.invalidateSubject(subjectId)
      enclosing?.invalidateSubject(subjectId)
    },
  }
  const admin = createAdmin<TAction, TResource, TRole, TScope>(boundAdapter, {
    cache: sink,
    mutations,
    orderedPolicies: config.policyCombine === 'first-applicable',
    rowCaps: rowCapsOf(config),
    transactional: true,
  })
  // `local.admin` would write through the transaction but invalidate and emit outside `pending`.
  Object.defineProperty(local, 'admin', { value: admin })
  // SECURITY: `local.withTransaction` would nest over `local`, so a write in the nested transaction cleared only
  // `local`'s caches and never reached the shared engine or its peers.
  Object.defineProperty(local, 'withTransaction', {
    value: (client: unknown): Bound.IamEngine<TAction, TResource, TRole, TScope, TMode> => {
      const bind = boundAdapter.withClient
      if (!bind) throwIamError('IAM_ENGINE_ADAPTER_NOT_TRANSACTIONAL')
      return buildBoundEngine(shared, bind.call(boundAdapter, client), config, makeEngine, sink)
    },
  })

  return {
    admin,
    authorize: (request) => local.authorize(request),
    can: (subjectId, action, resource, environment, scope) =>
      local.can(subjectId, action, resource, environment, scope),
    check: (subjectId, action, resource, environment, scope) =>
      local.check(subjectId, action, resource, environment, scope),
    engine: local,
    explain(subjectId, action, resource, environment, scope) {
      // `this` is not typed production, as the unbound `explain` requires of its receiver.
      return this.engine.explain(subjectId, action, resource, environment, scope)
    },
    getEffectiveRoles: (subjectId, scope) => local.getEffectiveRoles(subjectId, scope),
    pending,
    permissions: (subjectId, checks, environment, opts) => local.permissions(subjectId, checks, environment, opts),
  }
}
