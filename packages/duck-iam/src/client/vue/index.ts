/**
 * Vue 3 integration for duck-iam.
 * `createAccessPlugin`/`useAccess` are not module exports; build them once with `createIamVueAccess(vue)`.
 *
 * Usage (after building the surface, see {@link createIamVueAccess}):
 *
 *   app.use(createAccessPlugin(permissionMap)); // main.ts
 *
 *   const { can } = useAccess();
 *   const canManage = can("manage", "user", undefined, "admin");
 *   <button v-if="can('delete', 'post')">Delete</button>
 */

import type { DefineComponent } from 'vue'
import { throwIamError } from '../../core/errors'
import { toError } from '../../core/errors/normalize'
import type { IamClient } from '../../core/types'
import { iamBuildPermissionKey } from '../../shared/keys'
import { iamAllowedActions, iamCan, iamHasAnyOn, iamPermissionGranted } from '../../shared/permission-map'

/** Re-exported so consumers get key escaping and introspection instead of splitting keys on `':'`. */
export { iamAllowedActions, iamBuildPermissionKey, iamHasAnyOn }

/**
 * Vue injection key for the access control state.
 * WARN: `Symbol.for`, not `Symbol()`: the ESM and CJS builds must share one key or `inject` misses `provide`.
 */
export const IAM_ACCESS_INJECTION_KEY = Symbol.for('@gentleduck/iam:access')

// Vue is a peer dep; consumers inject their own Vue via createIamVueAccess(vue). Only Vue's types are imported here,
// and a type import is erased from the build.

/** Minimal Vue ref type. */
interface VueRef<T> {
  value: T
}

/** What Vue's `computed` returns, and the least a ref passed to `provideAccess` must have. */
interface VueReadable<T> {
  readonly value: T
}

/**
 * What `provideAccess` takes: a map, read once; or a ref, a getter or a reactive object, which it follows.
 *
 * @template M - The permission map type.
 */
export type IamVuePermissionSource<M> = M | VueReadable<M> | (() => M)

/** Minimal Vue virtual node type. */
interface VNode {
  [key: string]: unknown
}

/** The four functions of Vue this client calls. */
interface VueLike {
  ref<T>(value: T): VueRef<T>
  inject<T>(key: symbol | string): T | undefined
  provide(key: symbol | string, value: unknown): void
  defineComponent(options: Record<string, unknown>): unknown
  /** Called only when `provideAccess` is given a ref, a getter or a reactive object to follow. */
  computed?<T>(getter: () => T): VueReadable<T>
  /** Not called, and free to leave out. */
  h?: unknown
}

/**
 * A ref, by the flag Vue's own `isRef` reads. A map from the server holding this key reads as a ref with no value,
 * which is the empty map: it denies.
 */
function isVueRef(value: unknown): value is VueReadable<unknown> {
  return typeof value === 'object' && value !== null && Reflect.get(value, '__v_isRef') === true
}

/** Whether `map` has exactly the own entries of `copy`, compared by value, without allocating. */
function sameEntries(copy: object, map: object): boolean {
  let count = 0
  for (const key in map) {
    if (!Object.hasOwn(map, key)) continue
    if (!Object.hasOwn(copy, key) || Reflect.get(copy, key) !== Reflect.get(map, key)) return false
    count++
  }
  for (const key in copy) if (Object.hasOwn(copy, key)) count--
  return count === 0
}

/** A frozen map granting only the keys both `a` and `b` grant with the literal `true`. */
function bothGrant<M extends object>(a: Readonly<M>, b: Readonly<M>): Readonly<M> {
  const out: Record<string, true> = {}
  for (const key in a) {
    if (iamPermissionGranted(a, key) && iamPermissionGranted(b, key)) out[key] = true
  }
  return Object.freeze(out) as Readonly<M>
}

/**
 * Whether `provideAccess` reads `source` once: anything but a getter, a ref, or a reactive or readonly object, which
 * it follows. Vue marks the last three with the flags its own `isRef`, `isReactive` and `isReadonly` read.
 */
function readsOnce<M>(source: IamVuePermissionSource<M>): source is M {
  if (typeof source === 'function') return false
  if (typeof source !== 'object' || source === null) return true
  if (isVueRef(source)) return false
  return Reflect.get(source, '__v_isReactive') !== true && Reflect.get(source, '__v_isReadonly') !== true
}

/** Minimal Vue application instance type. */
interface VueApp {
  provide(key: symbol | string, value: unknown): void
  config: { globalProperties: Record<string, unknown> }
}

/**
 * Builds the Vue 3 access control surface (composables, plugin, components).
 * Takes Vue's reactive utilities to avoid a hard dependency on the framework.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TScope - Constrains valid scope strings.
 * @param vue - Provides the host Vue module so we never bundle our own copy.
 * @returns `{ createAccessState, provideAccess, useAccess, usePermissions, createAccessPlugin, Can, Cannot, IAM_ACCESS_INJECTION_KEY }`.
 * @example
 * ```ts
 * import { defineComponent, inject, provide, ref } from 'vue'
 * import { createIamVueAccess } from '@gentleduck/iam/client/vue'
 *
 * export const { useAccess, createAccessPlugin } = createIamVueAccess({ ref, inject, provide, defineComponent })
 * ```
 */
export function createIamVueAccess<
  TAction extends string = string,
  TResource extends string = string,
  TScope extends string = string,
>(vue: VueLike) {
  const { ref, inject, provide, defineComponent } = vue

  /**
   * Create reactive access control state with can/cannot helpers.
   * NOTE: the map is copied in and frozen, as React's `AccessProvider` and `IamAccessClient` do. `Readonly`
   * erases at runtime, so a shared reference would let `map[key] = true` grant without going through `update()`.
   */
  function createAccessState(initialPermissions: IamClient.PartialPermissionMap<TAction, TResource, TScope>) {
    const snapshot = (map: IamClient.PartialPermissionMap<TAction, TResource, TScope>) => Object.freeze({ ...map })
    const permissions = ref(snapshot(initialPermissions))

    const can = (action: TAction, resource: TResource, resourceId?: string, scope?: TScope): boolean =>
      iamCan(permissions.value, action, resource, resourceId, scope)

    const cannot = (action: TAction, resource: TResource, resourceId?: string, scope?: TScope): boolean => {
      return !can(action, resource, resourceId, scope)
    }

    /**
     * Replaces the map. `since` is read by `provideAccess`'s state over a source it follows, and not here: a map read
     * once has no source to move on.
     */
    const update = (newPerms: IamClient.PartialPermissionMap<TAction, TResource, TScope>, _since?: number) => {
      permissions.value = snapshot(newPerms)
    }

    return {
      permissions,
      can,
      cannot,
      /** The revision to hand `update()` for a map fetched from now on. Always `0` here; see `update`. */
      revision: (): number => 0,
      update,
      allowedActions: (resource: TResource) => iamAllowedActions(permissions.value, resource),
      hasAnyOn: (resource: TResource) => iamHasAnyOn(permissions.value, resource),
    }
  }

  /**
   * Provide access control state to child components via Vue's provide/inject.
   * A map is read once, as `createAccessState` reads it. A ref, a getter (`() => props.permissions`) or a reactive
   * object is followed, which needs `computed` in the object passed to `createIamVueAccess`.
   */
  function provideAccess(
    source: IamVuePermissionSource<IamClient.PartialPermissionMap<TAction, TResource, TScope>>,
  ): ReturnType<typeof createAccessState> {
    const state = readsOnce(source) ? createAccessState(source) : followedState(source)
    provide(IAM_ACCESS_INJECTION_KEY, state)
    return state
  }

  /**
   * The state `provideAccess` builds over a source it follows.
   * SECURITY: a prop handed to `provideAccess` once was read once, so a component Vue reused for another subject kept
   * answering for the first. The snapshot is rebuilt by `computed` when the source changes, and only then, so a check
   * still costs one lookup and the map stays a frozen copy no write can turn into a grant.
   */
  function followedState(
    source: IamVuePermissionSource<IamClient.PartialPermissionMap<TAction, TResource, TScope>>,
  ): ReturnType<typeof createAccessState> {
    if (vue.computed === undefined) {
      throwIamError('IAM_CLIENT_VUE_COMPUTED_MISSING', {
        detail:
          '[@gentleduck/iam:vue] provideAccess() was given a ref, a getter or a reactive object, which it can only ' +
          'follow with computed. Pass computed to createIamVueAccess().',
      })
    }
    type Map = IamClient.PartialPermissionMap<TAction, TResource, TScope>
    const read = (): unknown => {
      const value = typeof source === 'function' ? source() : source
      return isVueRef(value) ? value.value : value
    }
    // A map that is not an object, such as a JSON `null`, reads as the empty map, as every client reads it. Each run
    // of the source is numbered, and the number lives in a new object, so `current` reruns after every run of the
    // source even when it yields the same map. Vue does not cache a computed while it renders on the server, so this
    // runs on every read there; while the source yields the same object with the same entries, the copy is reused.
    let runs = 0
    let lastRaw: object | undefined
    let lastCopy: Readonly<Map> = Object.freeze({})
    const fromSource = vue.computed((): { readonly map: Readonly<Map>; readonly run: number } => {
      const raw = read()
      const map = typeof raw === 'object' && raw !== null ? raw : undefined
      if (map === undefined || map !== lastRaw || !sameEntries(lastCopy, map)) {
        lastRaw = map
        lastCopy = Object.freeze(map === undefined ? {} : { ...map })
      }
      runs++
      return { map: lastCopy, run: runs }
    })
    // SECURITY: `update()` answers in full only until the source runs again. From then on a key is granted only
    // when both the update and the source grant it, until the next `update()`. The same map object, or one with the
    // same entries, is no proof the subject is the same: a store can hand two subjects one record. So a grant made
    // for one subject never reaches the next, and a revoke made through `update()` holds through a server render.
    let held: { readonly map: Readonly<Map>; readonly run: number } | null = null
    let both: { readonly a: object; readonly b: object; readonly map: Readonly<Map> } | null = null
    const updates = ref(0)
    const current = vue.computed((): Readonly<Map> => {
      void updates.value
      const source = fromSource.value
      if (held === null) return source.map
      if (held.run === source.run) return held.map
      if (both === null || both.a !== held.map || both.b !== source.map) {
        both = { a: held.map, b: source.map, map: bothGrant(held.map, source.map) }
      }
      return both.map
    })
    // SECURITY: a map fetched for one subject that lands after the source moved to the next applied in full to the
    // next until the source ran again, since `update()` took it as the current run's. Handed the `revision()` read
    // when the fetch started, it is taken as that run's: past it, it only narrows the source, so it grants nothing.
    const update = (newPerms: Map, since?: number): void => {
      const now = fromSource.value.run
      held = { map: Object.freeze({ ...newPerms }), run: since !== undefined && since < now ? since : now }
      updates.value++
    }
    // Vue's own computed ref, so a template unwraps it as it does the ref `createAccessState` holds. It is read-only:
    // replace the map with `update()`, or change the source.
    const permissions: VueRef<Readonly<Map>> = current
    const can = (action: TAction, resource: TResource, resourceId?: string, scope?: TScope): boolean =>
      iamCan(current.value, action, resource, resourceId, scope)

    return {
      permissions,
      can,
      cannot: (action: TAction, resource: TResource, resourceId?: string, scope?: TScope) =>
        !can(action, resource, resourceId, scope),
      /**
       * The revision of the source now. Read it when a fetch starts and hand it to `update()` with the map, so a map
       * that lands after the source moved to another subject only narrows that subject's.
       */
      revision: (): number => fromSource.value.run,
      update,
      allowedActions: (resource: TResource) => iamAllowedActions(current.value, resource),
      hasAnyOn: (resource: TResource) => iamHasAnyOn(current.value, resource),
    }
  }

  /** Composable to access the permission state from a parent provider. */
  function useAccess(): ReturnType<typeof createAccessState> {
    // Typed at the injection site, so only presence needs a runtime check.
    const state = inject<ReturnType<typeof createAccessState>>(IAM_ACCESS_INJECTION_KEY)
    if (!state) {
      throwIamError('IAM_CLIENT_PROVIDER_MISSING', {
        framework: 'vue',
        detail:
          '[@gentleduck/iam:vue] useAccess() called without provideAccess(). ' +
          'Use provideAccess() in a parent component or install the plugin.',
      })
    }
    return state
  }

  /**
   * Fetches a permission map and exposes it as reactive state; same shape as React's `usePermissions`.
   * NOTE: the map is cleared before each load and stays cleared on failure, so a refetch never shows
   * the previous subject's grants.
   *
   * @param fetchFn - Loads the permission map (typically one `fetch` call).
   * @returns `{ permissions, can, cannot, allowedActions, hasAnyOn, loading, error, refetch }`.
   */
  function usePermissions(fetchFn: () => Promise<IamClient.PartialPermissionMap<TAction, TResource, TScope>>) {
    // SECURITY: frozen, as React's is. One map is shown while each load runs and after a failed one, so a key written
    // into it read as granted during every later load, the next user's included.
    const empty: Readonly<IamClient.PartialPermissionMap<TAction, TResource, TScope>> = Object.freeze({})
    const permissions = ref(empty)
    const loading = ref(true)
    const error = ref<Error | null>(null)

    // NOTE: a run id, not a `cancelled` flag, so a slow earlier load cannot overwrite a newer one.
    let latestRun = 0

    const refetch = (): Promise<void> => {
      const run = ++latestRun
      permissions.value = empty
      error.value = null
      loading.value = true
      return fetchFn().then(
        (perms) => {
          if (run !== latestRun) return
          // `fetchFn` is a trust boundary: a copy keeps a later write to its body from granting, and a JSON
          // `null` body copies to the empty map.
          permissions.value = Object.freeze({ ...perms })
          loading.value = false
        },
        (err: unknown) => {
          if (run !== latestRun) return
          error.value = toError(err)
          loading.value = false
        },
      )
    }

    const can = (action: TAction, resource: TResource, resourceId?: string, scope?: TScope): boolean =>
      iamCan(permissions.value, action, resource, resourceId, scope)

    void refetch()

    return {
      allowedActions: (resource: TResource) => iamAllowedActions(permissions.value, resource),
      can,
      cannot: (action: TAction, resource: TResource, resourceId?: string, scope?: TScope) =>
        !can(action, resource, resourceId, scope),
      error,
      hasAnyOn: (resource: TResource) => iamHasAnyOn(permissions.value, resource),
      loading,
      permissions,
      refetch,
    }
  }

  /** Create a Vue plugin that installs access control globally. */
  function createAccessPlugin(permissions: IamClient.PartialPermissionMap<TAction, TResource, TScope>) {
    return {
      install(app: VueApp) {
        const state = createAccessState(permissions)
        app.provide(IAM_ACCESS_INJECTION_KEY, state)

        app.config.globalProperties.$can = state.can
        app.config.globalProperties.$cannot = state.cannot
      },
    }
  }

  /** Runtime prop schema shared by `Can`/`Cannot`, declared once so the two can't drift apart. */
  const PERMISSION_SLOT_PROPS = {
    action: { type: String, required: true },
    resource: { type: String, required: true },
    resourceId: { type: String, default: undefined },
    scope: { type: String, default: undefined },
  }

  /** Typing for {@link PERMISSION_SLOT_PROPS}, shared for the same reason: `Can`/`Cannot` can't drift apart. */
  type PermissionSlotProps = { action: TAction; resource: TResource; resourceId?: string; scope?: TScope }

  /**
   * What Vue's `defineComponent` returns for `Can` and `Cannot`, so `h()` and a template take them with no cast and
   * check their props.
   * NOTE: named here, since `VueLike` types what the app's `defineComponent` returns as `unknown`.
   */
  type PermissionSlot = DefineComponent<PermissionSlotProps>

  /**
   * Renders the default slot when the permission is granted, otherwise the `fallback` slot.
   *
   *   <Can action="read" resource="analytics">
   *     <template #default>Analytics</template>
   *     <template #fallback>Upgrade to Pro</template>
   *   </Can>
   */
  const Can = defineComponent({
    name: 'Can',
    props: PERMISSION_SLOT_PROPS,
    setup(props: PermissionSlotProps, { slots }: { slots: Record<string, (() => VNode[]) | undefined> }) {
      // biome-ignore lint/correctness/useHookAtTopLevel: this is a declarative component
      const { can } = useAccess()
      return () => {
        if (can(props.action, props.resource, props.resourceId, props.scope)) {
          return slots.default?.()
        }
        return slots.fallback?.()
      }
    },
  }) as PermissionSlot

  /** Renders the default slot only when the permission is denied. */
  const Cannot = defineComponent({
    name: 'Cannot',
    props: PERMISSION_SLOT_PROPS,
    setup(props: PermissionSlotProps, { slots }: { slots: Record<string, (() => VNode[]) | undefined> }) {
      // biome-ignore lint/correctness/useHookAtTopLevel: this is a declarative component
      const { cannot } = useAccess()
      return () => {
        if (cannot(props.action, props.resource, props.resourceId, props.scope)) {
          return slots.default?.()
        }
        return null
      }
    },
  }) as PermissionSlot

  return {
    createAccessState,
    provideAccess,
    useAccess,
    usePermissions,
    createAccessPlugin,
    Can,
    Cannot,
    IAM_ACCESS_INJECTION_KEY,
  }
}
