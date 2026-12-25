import { afterEach, describe, expect, it, vi } from 'vitest'
import { hasIamErrorCode } from '../../core/errors'
import type { IamClient } from '../../core/types'

function thrown(fn: () => unknown): unknown {
  try {
    fn()
    return undefined
  } catch (err) {
    return err
  }
}

import { iamBuildPermissionKey } from '../../shared/keys'
import * as ReactClient from '../react'
import { createIamAccessControl, createIamPermissionChecker, type IamReactClient } from '../react'
import * as VanillaClient from '../vanilla'
import { IamAccessClient } from '../vanilla'
import * as VueClient from '../vue'
import { createIamVueAccess } from '../vue'

// Drives one map through the React, Vue, and vanilla clients and compares the answers,
// since `SECURITY.md` treats the three as one supported surface.

/** Default `string` params: this is unvalidated server JSON, and the escaped key has no narrowed type. */
const MAP: IamClient.PartialPermissionMap = {
  '@org-1:read:post': true,
  'delete:post': true,
  // A resource whose own name contains the separator, escaped by the builder.
  [iamBuildPermissionKey('read', 'a:b')]: true,
  'read:comment': true,
  'read:post': true,
  'read:post:42': true,
  // Present but not granted: `=== true`, never truthiness.
  'write:post': false,
}

/** Narrows what the fake React captured, checking every member so a partial context cannot pass. */
function isContextValue(value: unknown): value is IamReactClient.IContextValue {
  if (typeof value !== 'object' || value === null) return false
  for (const member of ['can', 'cannot', 'allowedActions', 'hasAnyOn']) {
    if (typeof Reflect.get(value, member) !== 'function') return false
  }
  return typeof Reflect.get(value, 'permissions') === 'object'
}

/** Enough of React for the bindings under test; no `as never` at the call site. */
function makeReact() {
  const contextDefaults: unknown[] = []
  const rendered: unknown[] = []

  const React = {
    // biome-ignore lint/complexity/noBannedTypes: matches React's own useCallback signature
    useCallback: <T extends Function>(cb: T): T => cb,
    createContext: <T>(value: T) => {
      contextDefaults.push(value)
      return { Provider: null }
    },
    createElement: (_type: unknown, props: Record<string, unknown> | null) => {
      rendered.push(props?.value)
      return null
    },
    useContext: <T>(_context: { Provider: unknown }): T => {
      // Tests read captured values instead; a silent `undefined` here would pass assertions for the wrong reason.
      throw new Error('fake React: read contextDefault()/providedValue() instead of useContext()')
    },
    useEffect: () => undefined,
    useMemo: <T>(factory: () => T): T => factory(),
    // Only `usePermissions` uses state and nothing here drives it; throw rather than freeze state.
    useState: <T>(_initialState: T | (() => T)): [T, (value: T | ((prev: T) => T)) => void] => {
      throw new Error('fake React: usePermissions is not exercised here')
    },
  }

  /** The value `createContext` was given: the outside-a-provider behaviour. */
  const contextDefault = (): IamReactClient.IContextValue => {
    const value = contextDefaults[0]
    if (!isContextValue(value)) throw new Error('fake React captured no context value')
    return value
  }

  /** The value the provider passed down. */
  const providedValue = (): IamReactClient.IContextValue => {
    const value = rendered[rendered.length - 1]
    if (!isContextValue(value)) throw new Error('fake React captured no provider value')
    return value
  }

  return { React, contextDefault, providedValue }
}

/** Enough of Vue for `createAccessState`; `inject` is never provided here. */
function makeVue() {
  return {
    computed: <T>(getter: () => T) => ({
      get value() {
        return getter()
      },
    }),
    defineComponent: (options: Record<string, unknown>) => options,
    h: (type: unknown, props?: Record<string, unknown> | null, children?: unknown) => ({ children, props, type }),
    inject: () => undefined,
    provide: () => undefined,
    ref: <T>(value: T) => ({ value }),
  }
}

/** The three surfaces, each already holding {@link MAP}. */
function surfaces() {
  const react = createIamPermissionChecker(MAP)
  const vue = createIamVueAccess(makeVue()).createAccessState(MAP)
  const vanilla = new IamAccessClient(MAP)
  return [
    { name: 'react', ...react },
    { name: 'vue', ...vue },
    {
      allowedActions: (r: string) => vanilla.allowedActions(r),
      can: (a: string, r: string, id?: string, s?: string) => vanilla.can(a, r, id, s),
      cannot: (a: string, r: string, id?: string, s?: string) => vanilla.cannot(a, r, id, s),
      hasAnyOn: (r: string) => vanilla.hasAnyOn(r),
      name: 'vanilla',
    },
  ]
}

describe('the three clients answer the same map identically', () => {
  const CHECKS: ReadonlyArray<{ args: [string, string, string?, string?]; expected: boolean }> = [
    { args: ['read', 'post'], expected: true },
    { args: ['delete', 'post'], expected: true },
    // Value is `false`, not absent: a truthiness test would grant it.
    { args: ['write', 'post'], expected: false },
    { args: ['read', 'post', '42'], expected: true },
    { args: ['read', 'post', '43'], expected: false },
    { args: ['read', 'post', undefined, 'org-1'], expected: true },
    { args: ['read', 'post', undefined, 'org-2'], expected: false },
    // The escaped key round-trips through the builder on all three.
    { args: ['read', 'a:b'], expected: true },
    { args: ['manage', 'post'], expected: false },
  ]

  for (const { args, expected } of CHECKS) {
    it(`can(${JSON.stringify(args)}) === ${expected} everywhere`, () => {
      const answers = surfaces().map((s) => s.can(...args))
      expect(answers).toEqual([expected, expected, expected])
      expect(surfaces().map((s) => s.cannot(...args))).toEqual([!expected, !expected, !expected])
    })
  }

  // A naive `key.split(':')` reads `@org-1` as an action and `b` or `42` as resources; no client may.
  const INTROSPECTION: ReadonlyArray<{ actions: string[]; any: boolean; resource: string }> = [
    { actions: ['delete', 'read'], any: true, resource: 'post' },
    { actions: ['read'], any: true, resource: 'comment' },
    { actions: ['read'], any: true, resource: 'a:b' },
    { actions: [], any: false, resource: 'billing' },
    // The naive split's answers, none of which name a real resource.
    { actions: [], any: false, resource: '42' },
    { actions: [], any: false, resource: 'b' },
  ]

  for (const { actions, any, resource } of INTROSPECTION) {
    it(`allowedActions(${JSON.stringify(resource)}) agrees on all three`, () => {
      expect(surfaces().map((s) => s.allowedActions(resource).sort())).toEqual([actions, actions, actions])
      expect(surfaces().map((s) => s.hasAnyOn(resource))).toEqual([any, any, any])
    })
  }
})

// SECURITY.md lists "React, Vue, Vanilla" as one shipped client surface; a re-export missing from just one
// of the three (as `iamBuildPermissionKey` once was from vanilla) sends that framework's users back to
// hand-splitting keys on `':'`, which is exactly the escaping bug these helpers exist to prevent.
describe('the three modules re-export the same key/introspection helpers', () => {
  for (const name of ['iamBuildPermissionKey', 'iamAllowedActions', 'iamHasAnyOn'] as const) {
    it(`${name} is the identical function on react, vue, and vanilla`, () => {
      expect(VueClient[name]).toBe(ReactClient[name])
      expect(VanillaClient[name]).toBe(ReactClient[name])
    })
  }
})

/** Parses a map as it arrives (unvalidated JSON), so tests can pass values a `boolean` map type cannot express. */
function fromJson(json: string): IamClient.PartialPermissionMap {
  return JSON.parse(json)
}

describe('a grant is the boolean `true`, never merely truthy', () => {
  // `"false"`, `1`, and `{}` are truthy; reading any of them as a grant fails open in `can()` and `allowedActions()`.
  const HOSTILE = fromJson('{"read:post":"false","write:post":1,"admin:post":{},"delete:post":true}')

  function hostileSurfaces() {
    const react = createIamPermissionChecker(HOSTILE)
    const vue = createIamVueAccess(makeVue()).createAccessState(HOSTILE)
    const vanilla = new IamAccessClient(HOSTILE)
    return [
      { name: 'react', ...react },
      { name: 'vue', ...vue },
      {
        allowedActions: (r: string) => vanilla.allowedActions(r),
        can: (a: string, r: string, id?: string, s?: string) => vanilla.can(a, r, id, s),
        hasAnyOn: (r: string) => vanilla.hasAnyOn(r),
        name: 'vanilla',
      },
    ]
  }

  for (const action of ['read', 'write', 'admin']) {
    it(`can('${action}', 'post') is false on all three`, () => {
      expect(hostileSurfaces().map((s) => s.can(action, 'post'))).toEqual([false, false, false])
    })
  }

  it('allowedActions lists only the genuinely granted action', () => {
    expect(hostileSurfaces().map((s) => s.allowedActions('post'))).toEqual([['delete'], ['delete'], ['delete']])
  })

  it('hasAnyOn is still true, because one real grant remains', () => {
    expect(hostileSurfaces().map((s) => s.hasAnyOn('post'))).toEqual([true, true, true])
  })

  // Control: strip the one real grant and the whole resource goes dark.
  it('reports nothing when every value is merely truthy', () => {
    const onlyTruthy = fromJson('{"read:post":"false","write:post":1}')
    expect(new IamAccessClient(onlyTruthy).allowedActions('post')).toEqual([])
    expect(new IamAccessClient(onlyTruthy).hasAnyOn('post')).toBe(false)
  })
})

describe('a map that never arrived, or a segment that is not text, denies on every client', () => {
  /** What an untyped caller can hand a client: a JSON `null` body, or an integer primary key from JSON. */
  const nothing = (): IamClient.PartialPermissionMap => JSON.parse('null')
  const notText = (value: unknown): string => value as string

  /** Every surface that takes a map from the caller, each handed `map`. */
  function surfacesOver(map: IamClient.PartialPermissionMap) {
    const { React, providedValue } = makeReact()
    const { AccessProvider } = createIamAccessControl(React)
    AccessProvider({ children: null, permissions: map })
    const vanilla = new IamAccessClient(map)
    return [
      { name: 'react checker', ...createIamPermissionChecker(map) },
      { name: 'react provider', ...providedValue() },
      { name: 'vue state', ...createIamVueAccess(makeVue()).createAccessState(map) },
      {
        allowedActions: (r: string) => vanilla.allowedActions(r),
        can: (a: string, r: string, id?: string, s?: string) => vanilla.can(a, r, id, s),
        cannot: (a: string, r: string, id?: string, s?: string) => vanilla.cannot(a, r, id, s),
        hasAnyOn: (r: string) => vanilla.hasAnyOn(r),
        name: 'vanilla',
      },
    ]
  }

  const answers = (map: IamClient.PartialPermissionMap, args: [string, string, string?, string?]) =>
    surfacesOver(map).map((s) => {
      try {
        return { can: s.can(...args), cannot: s.cannot(...args), name: s.name }
      } catch (err) {
        return { name: s.name, threw: String(err) }
      }
    })
  const denied = (names: string[]) => names.map((name) => ({ can: false, cannot: true, name }))
  const NAMES = ['react checker', 'react provider', 'vue state', 'vanilla']

  it('a null map denies every check, with no throw', () => {
    expect(answers(nothing(), ['read', 'post'])).toEqual(denied(NAMES))
  })

  it('a null map lists no action and no resource', () => {
    const listed = surfacesOver(nothing()).map((s) => {
      try {
        return { actions: s.allowedActions('post'), any: s.hasAnyOn('post'), name: s.name }
      } catch (err) {
        return { name: s.name, threw: String(err) }
      }
    })
    expect(listed).toEqual(NAMES.map((name) => ({ actions: [], any: false, name })))
  })

  it("the react checker's map is empty, not null, when none arrived", () => {
    expect(createIamPermissionChecker(nothing()).permissions).toEqual({})
  })

  // Denied, not read as `'42'`: a check whose segment is not text names no key the server built.
  const GRANTS: IamClient.PartialPermissionMap = { '1:post': true, '@7:read:post': true, 'delete:post:42': true }
  const CASES: ReadonlyArray<{ args: [string, string, string?, string?]; label: string }> = [
    { args: ['delete', 'post', notText(42)], label: 'a numeric record id' },
    { args: ['read', 'post', undefined, notText(7)], label: 'a numeric scope' },
    { args: [notText(1), 'post'], label: 'a numeric action' },
    { args: ['delete', notText({ toString: () => 'post' })], label: 'an object resource' },
  ]
  for (const { args, label } of CASES) {
    it(`${label} denies on every client, with no throw`, () => {
      expect(answers(GRANTS, args)).toEqual(denied(NAMES))
    })
  }

  // Control: the same grants answer true with the segments as text, so the denies above are the type test's.
  it('the same grants allow when every segment is text', () => {
    expect(answers(GRANTS, ['delete', 'post', '42']).map((a) => a.can)).toEqual([true, true, true, true])
    expect(answers(GRANTS, ['read', 'post', undefined, '7']).map((a) => a.can)).toEqual([true, true, true, true])
  })
})

describe('react reports a missing provider the way vue does', () => {
  const original = process.env.NODE_ENV

  afterEach(() => {
    process.env.NODE_ENV = original
  })

  it('throws in development, on every member of the context', () => {
    process.env.NODE_ENV = 'development'
    const { React, contextDefault } = makeReact()
    createIamAccessControl(React)
    const ctx = contextDefault()
    for (const fn of [
      () => ctx.can('read', 'post'),
      () => ctx.cannot('read', 'post'),
      () => ctx.allowedActions('post'),
      () => ctx.hasAnyOn('post'),
    ]) {
      expect(thrown(fn)).toBeDefined()
      expect(hasIamErrorCode(thrown(fn), 'IAM_CLIENT_PROVIDER_MISSING')).toBe(true)
    }
  })

  it('still fails closed in production rather than throwing out of a render', () => {
    process.env.NODE_ENV = 'production'
    const { React, contextDefault } = makeReact()
    createIamAccessControl(React)
    const ctx = contextDefault()
    expect(ctx.can('read', 'post')).toBe(false)
    expect(ctx.cannot('read', 'post')).toBe(true)
    expect(ctx.allowedActions('post')).toEqual([])
    expect(ctx.hasAnyOn('post')).toBe(false)
    expect(ctx.permissions).toEqual({})
  })

  // Without an explicit development signal, deny rather than throw out of a render.
  it('denies rather than throws when there is no signal', () => {
    process.env.NODE_ENV = 'test'
    const { React, contextDefault } = makeReact()
    createIamAccessControl(React)
    const ctx = contextDefault()
    expect(ctx.can('read', 'post')).toBe(false)
    expect(ctx.hasAnyOn('post')).toBe(false)
  })

  // What a browser bundle sees when nothing defines `process` for it.
  it.each([
    ['no `process`', undefined],
    ['a `process` without `env`', {}],
  ])('denies rather than throws with %s', (_name, stand) => {
    const { React, contextDefault } = makeReact()
    let answers: boolean[]
    vi.stubGlobal('process', stand)
    try {
      createIamAccessControl(React)
      const ctx = contextDefault()
      answers = [ctx.can('read', 'post'), ctx.cannot('read', 'post'), ctx.hasAnyOn('post')]
    } finally {
      vi.unstubAllGlobals()
    }
    expect(answers).toEqual([false, true, false])
  })

  // Control: the throwing default must not leak into a correctly wired tree.
  it('a provider inside the same development build still answers from its map', () => {
    process.env.NODE_ENV = 'development'
    const { React, providedValue } = makeReact()
    const { AccessProvider } = createIamAccessControl(React)
    AccessProvider({ children: null, permissions: MAP })
    const ctx = providedValue()
    expect(ctx.can('read', 'post')).toBe(true)
    expect(ctx.can('write', 'post')).toBe(false)
    expect(ctx.allowedActions('post').sort()).toEqual(['delete', 'read'])
    expect(ctx.hasAnyOn('billing')).toBe(false)
  })
})

describe('a write to the map behind a surface does not grant', () => {
  /** The provider-shaped surfaces: each is handed a map an app keeps a reference to. */
  function providers(map: IamClient.PartialPermissionMap) {
    const { React, providedValue } = makeReact()
    const { AccessProvider } = createIamAccessControl(React)
    AccessProvider({ children: null, permissions: map })
    const vanilla = new IamAccessClient(map)
    return [
      { can: providedValue().can, exposed: providedValue().permissions, name: 'react provider' },
      { can: (a: string, r: string) => vanilla.can(a, r), exposed: vanilla.permissions, name: 'vanilla' },
      (() => {
        const state = createIamVueAccess(makeVue()).createAccessState(map)
        return { can: state.can, exposed: state.permissions.value, name: 'vue state' }
      })(),
    ]
  }

  it("a later write to the caller's own map is not a grant", () => {
    const map: IamClient.PartialPermissionMap = {}
    const built = providers(map)
    const before = Object.fromEntries(built.map((s) => [s.name, s.can('delete', 'post')]))
    Reflect.set(map, 'delete:post', true)
    const after = Object.fromEntries(built.map((s) => [s.name, s.can('delete', 'post')]))
    expect({ after, before }).toEqual({
      after: { 'react provider': false, vanilla: false, 'vue state': false },
      before: { 'react provider': false, vanilla: false, 'vue state': false },
    })
  })

  it('a write through the map each surface exposes is not a grant either', () => {
    const built = providers({})
    for (const surface of built) Reflect.set(surface.exposed, 'delete:post', true)
    expect(Object.fromEntries(built.map((s) => [s.name, s.can('delete', 'post')]))).toEqual({
      'react provider': false,
      vanilla: false,
      'vue state': false,
    })
  })

  it('vue update() takes its own copy, as vanilla update() does', () => {
    const state = createIamVueAccess(makeVue()).createAccessState({})
    const next: IamClient.PartialPermissionMap = { 'read:post': true }
    state.update(next)
    expect(state.can('read', 'post')).toBe(true)
    Reflect.set(next, 'delete:post', true)
    expect(state.can('delete', 'post')).toBe(false)

    const vanilla = new IamAccessClient({})
    const next2: IamClient.PartialPermissionMap = { 'read:post': true }
    vanilla.update(next2)
    Reflect.set(next2, 'delete:post', true)
    expect({ delete: vanilla.can('delete', 'post'), read: vanilla.can('read', 'post') }).toEqual({
      delete: false,
      read: true,
    })
  })

  // The one surface that shares the caller's map on purpose; its docblock says so, so pin it rather than
  // let a later sweep "fix" it into a copy and change what `createIamPermissionChecker` is for.
  it("createIamPermissionChecker reads the caller's map live, by contract", () => {
    const map: IamClient.PartialPermissionMap = {}
    const checker = createIamPermissionChecker(map)
    const before = checker.can('delete', 'post')
    Reflect.set(map, 'delete:post', true)
    expect({ after: checker.can('delete', 'post'), before }).toEqual({ after: true, before: false })
  })
})

describe('vue has an async path with the same shape react has', () => {
  it('starts empty and loading, then serves the fetched map', async () => {
    const { usePermissions } = createIamVueAccess(makeVue())
    const state = usePermissions(async () => MAP)

    expect(state.loading.value).toBe(true)
    expect(state.can('read', 'post')).toBe(false)

    await state.refetch()

    expect(state.loading.value).toBe(false)
    expect(state.error.value).toBeNull()
    expect(state.can('read', 'post')).toBe(true)
    expect(state.allowedActions('post').sort()).toEqual(['delete', 'read'])
    expect(state.hasAnyOn('post')).toBe(true)
  })

  // The previous subject's grants must not survive an in-flight or failed refetch.
  it('drops the previous subject the moment a refetch starts', async () => {
    const { usePermissions } = createIamVueAccess(makeVue())
    let current: IamClient.PartialPermissionMap = { 'delete:post': true }
    const state = usePermissions(async () => current)
    await state.refetch()
    expect(state.can('delete', 'post')).toBe(true)

    current = { 'read:post': true }
    const inFlight = state.refetch()
    expect(state.loading.value).toBe(true)
    expect(state.can('delete', 'post')).toBe(false)
    await inFlight
    expect(state.can('delete', 'post')).toBe(false)
    expect(state.can('read', 'post')).toBe(true)
  })

  it('does not keep the old map when the refetch fails', async () => {
    const { usePermissions } = createIamVueAccess(makeVue())
    let fail = false
    const state = usePermissions(async () => {
      if (fail) throw new Error('session expired')
      return MAP
    })
    await state.refetch()
    expect(state.can('read', 'post')).toBe(true)

    fail = true
    await state.refetch()
    expect(state.can('read', 'post')).toBe(false)
    expect(state.error.value?.message).toBe('session expired')
    expect(state.loading.value).toBe(false)
  })

  // Two loads overlap and the slow earlier one resolves last; it must not win.
  it('a superseded slow fetch never overwrites a newer one', async () => {
    const { usePermissions } = createIamVueAccess(makeVue())
    const gates: Array<(map: IamClient.PartialPermissionMap) => void> = []
    const state = usePermissions(() => new Promise<IamClient.PartialPermissionMap>((resolve) => gates.push(resolve)))

    // The composable loads once on creation, so that call holds gate 0.
    expect(gates).toHaveLength(1)

    const first = state.refetch()
    const second = state.refetch()
    // Later request settles first, earlier one arrives afterwards.
    gates[2]?.({ 'read:post': true })
    await second
    gates[1]?.({ 'delete:post': true })
    await first

    expect(state.can('read', 'post')).toBe(true)
    expect(state.can('delete', 'post')).toBe(false)
  })
})
