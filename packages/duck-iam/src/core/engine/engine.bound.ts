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
    explain(
      this: IamEngine<TAction, TResource, TRole, TScope, 'development'>,
      subjectId: string,
      action: TAction,
      resource: IamRequest.IResource<TResource>,
      environment?: IamRequest.IEnvironment,
      scope?: TScope,
    ): Promise<Explain.IResult>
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
 * The sinks of the transaction a nested one is in: each write of the nested one reaches its cache sink at once, and
 * its flush hands the cache sink what it drained and the mutation sink its events. `opened` learns of each nested
 * pending, so a flush can say what one left unsent.
 */
export interface IEnclosing<TRole extends string = string, TScope extends string = string> {
  readonly cache: Pending.ICacheSink<TRole>
  readonly mutations: Pending.IMutationSink<TRole, TScope>
  opened(unsent: () => number): void
}

/** Writes `message` to the console, and nothing more when that throws. */
function loudly(message: string): void {
  try {
    console.error(message)
  } catch {
    /* last-resort: give up logging */
  }
}

/**
 * Builds the bound view over a private engine with the transaction-bound adapter and fresh caches.
 * NOTE: caches of its own, so what it reads of the uncommitted writes never enters the shared ones.
 * `enclosing` holds the sinks of the transaction this one is nested in.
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
  enclosing?: IEnclosing<TRole, TScope>,
): Bound.IamEngine<TAction, TResource, TRole, TScope, TMode> {
  // Drop the invalidator: never broadcast mid-transaction, nor leak a subscription per transaction.
  // Buffered invalidations broadcast through the parent on flush, after commit.
  const { invalidator: _dropped, ...rest } = config
  const local = makeEngine({ ...rest, adapter: boundAdapter })

  // Mutation events buffer with the invalidations and drain on flush, so a rolled-back transaction emits nothing.
  // SECURITY: the hook is read at the flush, as a method of the hooks object. Read once and called bare, a hook added
  // before the commit was never called, and one that is a method of a class lost its `this` and threw, unheard.
  const hooks = config.hooks
  const hookTimeoutMs = config.hookTimeoutMs ?? DEFAULT_HOOK_TIMEOUT_MS
  const toHook = async (event: IamEngineTypes.IMutationEvent<TRole, TScope>): Promise<void> => {
    if (hooks?.onMutation !== undefined) {
      await safeHookCall(() => hooks.onMutation?.(event), 'onMutation', hookTimeoutMs)
    }
  }
  // What a nested transaction's flush handed the one it is in, so its discard can take it back.
  const handedUp: IamEngineTypes.IMutationEvent<TRole, TScope>[] = []
  const drained: Pending.Invalidation<TRole>[] = []
  // What each pending nested in this one has not sent, its own nested ones included.
  const nested: (() => number)[] = []
  const unsentBelow = (): number => nested.reduce((sum, unsent) => sum + unsent(), 0)
  // What a rollback clears: this view, the shared engine in this process alone, and the view this one is in, as each
  // may have read the rolled-back rows.
  // SECURITY: a nested transaction's rollback also clears the outer view, which may have read its rows.
  const forget: Pending.ICacheSink<TRole> = bothSinks(
    {
      invalidatePolicies: () => local.cache.invalidatePolicies({ broadcast: false }),
      invalidateRoles: (roleId) => local.cache.invalidateRoles(roleId, { broadcast: false }),
      invalidateSubject: (subjectId) => local.cache.invalidateSubject(subjectId, { broadcast: false }),
    },
    enclosing === undefined ? shared.rolledBack : bothSinks(shared.rolledBack, enclosing.cache),
  )
  // SECURITY: only the outermost flush, after the real commit, clears the shared caches, tells the peers and sends
  // events. A nested transaction is a savepoint: its flush, once the savepoint is released, hands what it drained to
  // the transaction it is in, and its discard takes that back. A nested flush that cleared the shared caches and
  // published before the commit let a peer load the old rows again in between. Events sent to the outer buffer as
  // they were made were sent for a savepoint rolled back with no discard, writes that never happened.
  const target: IFlushTarget<TRole> =
    enclosing === undefined
      ? shared.committed
      : {
          invalidatePolicies: () => {
            drained.push({ kind: 'policies' })
            enclosing.cache.invalidatePolicies()
          },
          invalidateRoles: (roleId) => {
            drained.push({ kind: 'roles', ...(roleId !== undefined && { roleId }) })
            enclosing.cache.invalidateRoles(roleId)
          },
          invalidateSubject: (subjectId) => {
            drained.push({ kind: 'subject', subjectId })
            enclosing.cache.invalidateSubject(subjectId)
          },
        }
  const { cache, mutations, pending } = createPending<TRole, TScope>(
    target,
    enclosing === undefined
      ? toHook
      : (event) => {
          handedUp.push(event)
          enclosing.mutations.emit(event)
        },
    forget,
    {
      // A savepoint rolled back after its release takes back what its flush handed up, and clears what it drained.
      discard: () => {
        for (const event of handedUp.splice(0)) enclosing?.mutations.retract?.(event)
        for (const entry of drained.splice(0)) {
          if (entry.kind === 'subject') forget.invalidateSubject(entry.subjectId)
          else if (entry.kind === 'policies') forget.invalidatePolicies()
          else forget.invalidateRoles(entry.roleId)
        }
      },
      // NOTE: a nested pending neither flushed nor discarded may belong to a savepoint released or rolled back, so its
      // events are neither sent nor dropped quietly. Its invalidations reached this buffer at each write.
      flush: () => {
        const unsent = unsentBelow()
        if (unsent === 0) return
        loudly(
          `[@gentleduck/iam:pending] flush() found ${unsent} mutation event${unsent === 1 ? '' : 's'} of a nested ` +
            'transaction neither flushed nor discarded, and did not send them. Flush a nested pending once its ' +
            'savepoint is released, and discard it after a rollback to it.',
        )
      },
    },
  )
  enclosing?.opened(() => pending.mutationSize + unsentBelow())
  // What a savepoint nested in this one hands up. Taking back an event this one has already handed up takes it back
  // from the one this is in too.
  const events: Pending.IMutationSink<TRole, TScope> = {
    emit: (event) => mutations.emit(event),
    retract: (event) => {
      mutations.retract?.(event)
      const at = handedUp.lastIndexOf(event)
      if (at === -1) return
      handedUp.splice(at, 1)
      enclosing?.mutations.retract?.(event)
    },
  }

  // Two sinks per write: local caches drop at once for read-after-write; shared caches learn on flush.
  // `broadcast: false` states the intent, though the local engine has no invalidator anyway.
  // SECURITY: a nested transaction's write also reaches the outer one, its view and its buffer, so the outer flush
  // after the commit clears the shared caches for it, whether or not the nested one was flushed.
  const sink: Pending.ICacheSink<TRole> = {
    invalidatePolicies: () => {
      local.cache.invalidatePolicies({ broadcast: false })
      cache.invalidatePolicies()
      enclosing?.cache.invalidatePolicies()
    },
    invalidateRoles: (roleId?: TRole) => {
      local.cache.invalidateRoles(roleId, { broadcast: false })
      cache.invalidateRoles(roleId)
      enclosing?.cache.invalidateRoles(roleId)
    },
    invalidateSubject: (subjectId: string) => {
      local.cache.invalidateSubject(subjectId, { broadcast: false })
      cache.invalidateSubject(subjectId)
      enclosing?.cache.invalidateSubject(subjectId)
    },
  }
  const admin = createAdmin<TAction, TResource, TRole, TScope>(boundAdapter, {
    cache: sink,
    mutations,
    orderedPolicies: config.policyCombine === 'first-applicable',
    failsOpen: config.defaultEffect === 'allow',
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
      return buildBoundEngine(shared, bind.call(boundAdapter, client), config, makeEngine, {
        cache: sink,
        mutations: events,
        opened: (unsent) => void nested.push(unsent),
      })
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
    // An arrow over `local`, as the others are: one that read `this` threw a TypeError taken off its object. The cast
    // stands for the receiver the unbound `explain` asks for; a production engine still throws at runtime.
    explain: ((
      subjectId: string,
      action: TAction,
      resource: IamRequest.IResource<TResource>,
      environment?: IamRequest.IEnvironment,
      scope?: TScope,
    ) =>
      (local as unknown as IamEngineImpl<TAction, TResource, TRole, TScope, 'development'>).explain(
        subjectId,
        action,
        resource,
        environment,
        scope,
      )) as Bound.IamEngine<TAction, TResource, TRole, TScope, TMode>['explain'],
    getEffectiveRoles: (subjectId, scope) => local.getEffectiveRoles(subjectId, scope),
    pending,
    permissions: (subjectId, checks, environment, opts) => local.permissions(subjectId, checks, environment, opts),
  }
}
