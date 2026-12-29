/**
 * React integration for duck-iam; the provider, hooks, and components come from `createIamAccessControl(React)`.
 * Server-driven (recommended) passes `engine.permissions()` output down; client-evaluated runs an Engine in the browser.
 *
 * Usage (server-driven):
 *
 *   export const { AccessProvider, useAccess, Can } = createIamAccessControl(React)
 *
 *   // Server:
 *   const perms = await engine.permissions(userId, [{ action: "delete", resource: "post" }]);
 *
 *   // Client:
 *   <AccessProvider permissions={perms}><App /></AccessProvider>
 *   const { can } = useAccess();
 *   if (can("manage", "user", undefined, "admin")) { ... }
 *   <Can action="manage" resource="team"><AdminPanel /></Can>
 */

import type { ReactNode } from 'react'
import { throwIamError } from '../../core/errors'
import { toError } from '../../core/errors/normalize'
import type { IamClient } from '../../core/types'
import { iamBuildPermissionKey } from '../../shared/keys'
import { iamAllowedActions, iamCan, iamHasAnyOn } from '../../shared/permission-map'

/** Re-exported so consumers get key escaping and introspection instead of splitting keys on `':'`. */
export { iamAllowedActions, iamBuildPermissionKey, iamHasAnyOn }

// React is a peer dep; consumers inject their own React via createIamAccessControl(React).

/** Minimal React context type. */
interface ReactContext<_T> {
  Provider: unknown
}

/** Minimal React API surface for dependency injection. */
interface ReactLike {
  createContext<T>(defaultValue: T): ReactContext<T>
  useContext<T>(context: ReactContext<T>): T
  useMemo<T>(factory: () => T, deps: readonly unknown[]): T
  // `Function` mirrors React's own useCallback<T extends Function> signature.
  useCallback<T extends Function>(callback: T, deps: readonly unknown[]): T
  createElement(type: unknown, props: Record<string, unknown> | null, ...children: ReactNode[]): ReactNode
  useState<T>(initialState: T | (() => T)): [T, (value: T | ((prev: T) => T)) => void]
  useEffect(effect: () => undefined | (() => void), deps?: readonly unknown[]): void
  /** Optional, for hand-built shims: React's runs in the commit's mutation phase, before every layout effect. */
  useInsertionEffect?(effect: () => undefined | (() => void), deps?: readonly unknown[]): void
  /** Optional, for hand-built shims: the fallback when `useInsertionEffect` is missing. */
  useLayoutEffect?(effect: () => undefined | (() => void), deps?: readonly unknown[]): void
}

/** React client types (type-only). Named `IamReactClient` to avoid clashing with the `React` namespace. */
export namespace IamReactClient {
  /** Core types surfaced here so a React-only app need not import `@gentleduck/iam/core`. */
  export type PermissionMap<
    TAction extends string = string,
    TResource extends string = string,
    TScope extends string = string,
  > = IamClient.PartialPermissionMap<TAction, TResource, TScope>

  export type PermissionKey<
    TAction extends string = string,
    TResource extends string = string,
    TScope extends string = string,
  > = IamClient.PermissionKey<TAction, TResource, TScope>

  /** One entry of the batch handed to `engine.permissions()`. */
  export type PermissionCheck<
    TAction extends string = string,
    TResource extends string = string,
    TScope extends string = string,
  > = IamClient.IPermissionCheck<TAction, TResource, TScope>

  /** What `createIamPermissionChecker` returns, for a consumer holding one. */
  export interface IChecker<
    TAction extends string = string,
    TResource extends string = string,
    TScope extends string = string,
  > {
    can: (action: TAction, resource: TResource, resourceId?: string, scope?: TScope) => boolean
    cannot: (action: TAction, resource: TResource, resourceId?: string, scope?: TScope) => boolean
    allowedActions: (resource: TResource) => string[]
    hasAnyOn: (resource: TResource) => boolean
    permissions: IamClient.PartialPermissionMap<TAction, TResource, TScope>
  }

  /**
   * Describes the value exposed by the {@link createIamAccessControl} React context.
   *
   * @template TAction - Constrains valid action strings.
   * @template TResource - Constrains valid resource strings.
   * @template TScope - Constrains valid scope strings.
   */
  export interface IContextValue<
    TAction extends string = string,
    TResource extends string = string,
    TScope extends string = string,
  > {
    /** The resolved permission map. */
    permissions: IamClient.PartialPermissionMap<TAction, TResource, TScope>
    /** Returns `true` if the action/resource combination is allowed. */
    can: (action: TAction, resource: TResource, resourceId?: string, scope?: TScope) => boolean
    /** Returns `true` if the action/resource combination is denied. */
    cannot: (action: TAction, resource: TResource, resourceId?: string, scope?: TScope) => boolean
    /** Lists every action granted on `resource` by the current map. */
    allowedActions: (resource: TResource) => string[]
    /** Returns `true` when the current map grants any action on `resource`. */
    hasAnyOn: (resource: TResource) => boolean
  }
}

/** Message shared by the context default and its tests. */
const MISSING_PROVIDER =
  '[@gentleduck/iam:react] useAccess() called outside <AccessProvider>. ' +
  'Wrap the tree in <AccessProvider permissions={...}> or use createIamPermissionChecker().'

/**
 * Whether a missing provider throws (as Vue does) instead of denying.
 * NOTE: opposite polarity to the devtools guard: only an explicit `'development'` throws, so a bundle
 * with no `process` shim never throws out of a render.
 */
function isDevelopment(): boolean {
  // `process` may be a Node global, a bundler shim, or lack `env`, so each step is checked.
  if (typeof process === 'undefined' || process === null) return false
  const env: unknown = Reflect.get(process, 'env')
  if (env === null || typeof env !== 'object') return false
  return Reflect.get(env, 'NODE_ENV') === 'development'
}

/** Whether two deps lists hold the same values, compared as React compares an effect's deps. */
function sameDeps(a: readonly unknown[] | undefined, b: readonly unknown[]): boolean {
  if (a === undefined || a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) {
    if (!Object.is(a[i], b[i])) return false
  }
  return true
}

/**
 * Builds the React access control surface (Provider, hooks, components).
 * Call once at app init and export the result so the whole app shares one context.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TScope - Constrains valid scope strings.
 * @param React - Provides the host React module so we never bundle our own copy.
 * @returns `{ AccessContext, AccessProvider, useAccess, usePermissions, Can, Cannot }`.
 * @example
 * ```ts
 * import React from 'react'
 * import { createIamAccessControl } from '@gentleduck/iam/client/react'
 *
 * export const { AccessProvider, useAccess, Can, Cannot } = createIamAccessControl(React)
 * ```
 */
export function createIamAccessControl<
  TAction extends string = string,
  TResource extends string = string,
  TScope extends string = string,
>(React: ReactLike) {
  const { createContext, useContext, useMemo, useCallback } = React
  // The hook `usePermissions` stores its fetcher with, picked once so every render calls the same hook. React's
  // insertion effect runs in the mutation phase, before any layout effect and any child's passive effect, so one that
  // calls `refetch()` on a user change already gets that user's fetcher. A shim with neither gets `useEffect`'s timing.
  const useCommitEffect = (React.useInsertionEffect ?? React.useLayoutEffect ?? React.useEffect).bind(React)

  // SECURITY: outside a provider every member fails closed, and throws in development so the wiring bug shows.
  const outsideProvider = (): never => {
    throwIamError('IAM_CLIENT_PROVIDER_MISSING', { framework: 'react', detail: MISSING_PROVIDER })
  }
  const AccessContext = createContext<IamReactClient.IContextValue<TAction, TResource, TScope>>({
    // SECURITY: frozen. Every render outside a provider, each server request's included, reads this one value, so a
    // key written into a plain `{}` read as granted in every later request, by whatever reads the map itself.
    permissions: NO_PERMISSIONS as IamClient.PartialPermissionMap<TAction, TResource, TScope>,
    can: () => (isDevelopment() ? outsideProvider() : false),
    cannot: () => (isDevelopment() ? outsideProvider() : true),
    allowedActions: () => (isDevelopment() ? outsideProvider() : []),
    hasAnyOn: () => (isDevelopment() ? outsideProvider() : false),
  })

  /** Context provider component that supplies permission data to the tree. */
  function AccessProvider({
    permissions,
    children,
  }: {
    permissions: IamClient.PartialPermissionMap<TAction, TResource, TScope>
    children: ReactNode
  }): ReactNode {
    const value = useMemo(() => {
      // NOTE: copied in and frozen out, so neither mutating the caller's map nor writing to the exposed
      // `permissions` changes `can()`. Frozen, not copied per read, because consumers use it as a hook dependency.
      const snapshot: IamClient.PartialPermissionMap<TAction, TResource, TScope> = Object.freeze({ ...permissions })
      const can = (action: TAction, resource: TResource, resourceId?: string, scope?: TScope): boolean =>
        iamCan(snapshot, action, resource, resourceId, scope)

      return {
        permissions: snapshot,
        can,
        cannot: (a: TAction, r: TResource, id?: string, s?: TScope) => !can(a, r, id, s),
        allowedActions: (resource: TResource) => iamAllowedActions(snapshot, resource),
        hasAnyOn: (resource: TResource) => iamHasAnyOn(snapshot, resource),
      }
    }, [permissions])

    return React.createElement(AccessContext.Provider, { value }, children)
  }

  /** Hook to access the permission context. */
  function useAccess(): IamReactClient.IContextValue<TAction, TResource, TScope> {
    return useContext(AccessContext)
  }

  /** Declarative component that renders children only when the permission is granted. */
  function Can({
    action,
    resource,
    resourceId,
    scope,
    children,
    fallback = null,
  }: {
    action: TAction
    resource: TResource
    resourceId?: string
    scope?: TScope
    children: ReactNode
    fallback?: ReactNode
  }): ReactNode {
    const { can } = useAccess()
    return can(action, resource, resourceId, scope) ? children : fallback
  }

  /** Declarative component that renders children only when the permission is denied. */
  function Cannot({
    action,
    resource,
    resourceId,
    scope,
    children,
  }: {
    action: TAction
    resource: TResource
    resourceId?: string
    scope?: TScope
    children: ReactNode
  }): ReactNode {
    const { cannot } = useAccess()
    return cannot(action, resource, resourceId, scope) ? children : null
  }

  /**
   * Loading placeholder with a stable identity, so state is not re-set every render.
   * NOTE: frozen because every hook from this factory holds it; a write would grant that key in all of them.
   */
  const EMPTY_PERMISSIONS: IamClient.PartialPermissionMap<TAction, TResource, TScope> = Object.freeze({})

  /**
   * Fetches a permission map and exposes it as React state.
   *
   * @param fetchFn - Loads the permission map (typically one `fetch` call).
   * @param deps - Reload triggers (default `[]`); list the subject id `fetchFn` closes over, or call `refetch`.
   * @returns `{ permissions, can, cannot, allowedActions, hasAnyOn, loading, error, refetch }`.
   */
  function usePermissions(
    fetchFn: () => Promise<IamClient.PartialPermissionMap<TAction, TResource, TScope>>,
    deps: readonly unknown[] = [],
  ) {
    const [permissions, setPermissions] = React.useState(EMPTY_PERMISSIONS)
    const [loading, setLoading] = React.useState(true)
    const [error, setError] = React.useState<Error | null>(null)

    // Run bookkeeping in a `useState` box, since adding `useRef` to `ReactLike` would break hand-built shims.
    // NOTE: `latest` is a run id so a slow earlier load cannot overwrite a newer one; `unmounted` covers teardown.
    // `fn` and `deps` are the committed render's; `loadedFor` is the `deps` the state above was last reset for.
    const [run] = React.useState(() => ({
      deps,
      fn: fetchFn,
      latest: 0,
      loadedFor: undefined as readonly unknown[] | undefined,
      unmounted: false,
    }))
    // SECURITY: the fetcher and its deps are stored together at commit, never in render. A render React throws away,
    // such as an account switch in a transition that suspends, must not hand the committed screen's `refetch()` the
    // next account's fetcher. Stored before every effect of the commit, so a deps change loads the fetcher that changed
    // them, and a layout or child effect that calls `refetch()` runs the committed one.
    useCommitEffect(() => {
      run.fn = fetchFn
      run.deps = deps
      return undefined
    })

    // NOTE: `load` is memoised on `deps`, which exclude `fetchFn`, so it reads `fetchFn` from the box.
    // A captured one would make `refetch()` reload the first render's subject.
    const load = useCallback((): Promise<void> => {
      const id = ++run.latest
      run.loadedFor = run.deps
      // NOTE: clear the map and error first, so `can()` never serves the previous subject's grants while
      // a refetch is in flight or after it fails. Gate the old UI on `loading` instead.
      setPermissions(EMPTY_PERMISSIONS)
      setError(null)
      setLoading(true)
      const stale = (): boolean => run.unmounted || id !== run.latest
      return run.fn().then(
        (perms: IamClient.PartialPermissionMap<TAction, TResource, TScope>) => {
          if (stale()) return
          // `fetchFn` is a trust boundary: a copy keeps a later write to its body from granting, and a JSON
          // `null` body copies to the empty map.
          setPermissions(Object.freeze({ ...perms }))
          setLoading(false)
        },
        (err: unknown) => {
          if (stale()) return
          // A rejection can carry a string or a `Response`; normalise it to match `Error | null`.
          setError(toError(err))
          setLoading(false)
        },
      )
    }, deps)

    React.useEffect(() => {
      run.unmounted = false
      void load()
      return () => {
        run.unmounted = true
      }
    }, deps)

    // SECURITY: the state belongs to the deps its last load was started for, and a load starts only after commit. So
    // the render after a deps change still holds the previous subject's map: answer it as loading with no grant, or
    // that commit shows one user's controls to the next. The same holds for a map a stale load wrote meanwhile.
    const current = sameDeps(run.loadedFor, deps)
    const map = current ? permissions : EMPTY_PERMISSIONS

    const can = useCallback(
      (action: TAction, resource: TResource, resourceId?: string, scope?: TScope) =>
        iamCan(map, action, resource, resourceId, scope),
      [map],
    )

    return {
      permissions: map,
      can,
      cannot: (action: TAction, resource: TResource, resourceId?: string, scope?: TScope) =>
        !can(action, resource, resourceId, scope),
      allowedActions: (resource: TResource) => iamAllowedActions(map, resource),
      hasAnyOn: (resource: TResource) => iamHasAnyOn(map, resource),
      loading: current ? loading : true,
      error: current ? error : null,
      // Manual reload, matching Vue; needed when a sign-out or account switch does not change `deps`.
      refetch: load,
    }
  }

  return {
    AccessContext,
    AccessProvider,
    useAccess,
    usePermissions,
    Can,
    Cannot,
  }
}

/** What {@link createIamPermissionChecker} reads when no map arrived. Frozen, so a write through it grants nothing. */
const NO_PERMISSIONS: IamClient.PartialPermissionMap = Object.freeze({})

/**
 * Builds a standalone permission checker for one-off, outside-provider, or non-React checks.
 * Reads and returns the caller's own map, without the copy `AccessProvider` makes. A map that never arrived (a JSON
 * `null` body, an `undefined` prop) reads as the empty map, as every other client reads it, so each check denies.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TScope - Constrains valid scope strings.
 * @param map - Provides the permission map (typically from `engine.permissions(...)`).
 * @returns `{ can, cannot, allowedActions, hasAnyOn, permissions }`.
 */
export function createIamPermissionChecker<
  TAction extends string = string,
  TResource extends string = string,
  TScope extends string = string,
>(
  map: IamClient.PartialPermissionMap<TAction, TResource, TScope>,
): IamReactClient.IChecker<TAction, TResource, TScope> {
  // SECURITY: `fetchFn` output and props are unvalidated, so `null` reaches here despite the type.
  const permissions: IamClient.PartialPermissionMap<TAction, TResource, TScope> =
    typeof map === 'object' && map !== null ? map : NO_PERMISSIONS
  const can = (action: TAction, resource: TResource, resourceId?: string, scope?: TScope): boolean =>
    iamCan(permissions, action, resource, resourceId, scope)

  return {
    can,
    cannot: (action: TAction, resource: TResource, resourceId?: string, scope?: TScope): boolean => {
      return !can(action, resource, resourceId, scope)
    },
    allowedActions: (resource: TResource) => iamAllowedActions(permissions, resource),
    hasAnyOn: (resource: TResource) => iamHasAnyOn(permissions, resource),
    permissions,
  }
}
