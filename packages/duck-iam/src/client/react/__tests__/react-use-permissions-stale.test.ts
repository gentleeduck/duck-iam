// @vitest-environment jsdom
import { act, cleanup, render } from '@testing-library/react'
import * as RealReact from 'react'
import { afterEach, describe, expect, it } from 'vitest'
import type { IamClient } from '../../../core/types'
import { createIamAccessControl } from '../index'

type A = 'read' | 'delete'
type R = 'post'
type S = 'org-1'

/** A deps-aware fake React; `react.test.ts`'s harness runs each effect at most once, so it cannot refetch. */
function makeReact() {
  const states: { value: unknown }[] = []
  const effects: { deps?: readonly unknown[]; cleanup?: () => void }[] = []
  const queued: (() => void)[] = []
  let stateIdx = 0
  let effectIdx = 0

  const depsChanged = (a?: readonly unknown[], b?: readonly unknown[]): boolean =>
    !a || !b || a.length !== b.length || a.some((v, i) => !Object.is(v, b[i]))

  const React = {
    createContext: <T>(value: T) => ({ Provider: null, current: value }),
    // biome-ignore lint/complexity/noBannedTypes: matches React's own useCallback signature
    useCallback: <T extends Function>(cb: T): T => cb,
    useContext: <T>(ctx: { current: T }): T => ctx.current,
    useEffect(effect: () => void | (() => void), deps?: readonly unknown[]): void {
      const i = effectIdx++
      const prev = effects[i]
      if (prev && !depsChanged(prev.deps, deps)) return
      prev?.cleanup?.()
      const slot: { deps?: readonly unknown[]; cleanup?: () => void } = { deps }
      effects[i] = slot
      queued.push(() => {
        const cleanup = effect()
        if (typeof cleanup === 'function') slot.cleanup = cleanup
      })
    },
    useMemo: <T>(factory: () => T): T => factory(),
    // Honours the lazy initialiser, as real React does and `ReactLike` declares.
    useState<T>(initial: T | (() => T)): [T, (v: T) => void] {
      const i = stateIdx++
      states[i] ??= { value: typeof initial === 'function' ? (initial as () => T)() : initial }
      const slot = states[i]!
      return [slot.value as T, (v: T) => (slot.value = v)]
    },
  }

  return {
    React,
    beginRender: () => {
      stateIdx = 0
      effectIdx = 0
    },
    flush: async () => {
      while (queued.length > 0) queued.shift()!()
      await new Promise((r) => setTimeout(r, 0))
    },
  }
}

const perms = (map: Record<string, boolean>) => map as unknown as IamClient.PermissionMap<A, R, S>

describe('usePermissions does not serve a previous subject', () => {
  it('answers false while a refetch for a new subject is in flight', async () => {
    const { React, beginRender, flush } = makeReact()
    const { usePermissions } = createIamAccessControl<A, R, S>(React as never)

    const alice = async () => perms({ 'delete:post': true })
    let release = (): void => {}
    const bob = () =>
      new Promise<IamClient.PermissionMap<A, R, S>>((r) => {
        release = () => r(perms({}))
      })

    beginRender()
    usePermissions(alice, ['alice'])
    await flush()
    beginRender()
    expect(usePermissions(alice, ['alice']).can('delete', 'post')).toBe(true)

    // Subject changes; bob's fetch has not resolved.
    beginRender()
    usePermissions(bob, ['bob'])
    await flush()
    beginRender()
    const inFlight = usePermissions(bob, ['bob'])
    expect(inFlight.loading).toBe(true)
    expect(inFlight.can('delete', 'post')).toBe(false)

    release()
    await flush()
  })

  it('answers false after a failed refetch, rather than keeping the old grants', async () => {
    const { React, beginRender, flush } = makeReact()
    const { usePermissions } = createIamAccessControl<A, R, S>(React as never)

    const alice = async () => perms({ 'delete:post': true })
    const failing = async (): Promise<IamClient.PermissionMap<A, R, S>> => {
      throw new Error('403 for bob')
    }

    beginRender()
    usePermissions(alice, ['alice'])
    await flush()
    beginRender()
    expect(usePermissions(alice, ['alice']).can('delete', 'post')).toBe(true)

    beginRender()
    usePermissions(failing, ['bob'])
    await flush()
    beginRender()
    const failed = usePermissions(failing, ['bob'])
    expect(failed.can('delete', 'post')).toBe(false)
    expect(failed.error?.message).toBe('403 for bob')
  })

  it('clears a previous error when a new fetch starts', async () => {
    const { React, beginRender, flush } = makeReact()
    const { usePermissions } = createIamAccessControl<A, R, S>(React as never)

    const failing = async (): Promise<IamClient.PermissionMap<A, R, S>> => {
      throw new Error('boom')
    }
    const ok = async () => perms({ 'read:post': true })

    beginRender()
    usePermissions(failing, ['a'])
    await flush()
    beginRender()
    expect(usePermissions(failing, ['a']).error).not.toBeNull()

    beginRender()
    usePermissions(ok, ['b'])
    await flush()
    beginRender()
    const recovered = usePermissions(ok, ['b'])
    expect(recovered.error).toBeNull()
    expect(recovered.can('read', 'post')).toBe(true)
  })
})

describe('usePermissions answers like useAccess', () => {
  it('cannot, allowedActions and hasAnyOn read the loaded map', async () => {
    const { React, beginRender, flush } = makeReact()
    const { usePermissions } = createIamAccessControl<A, R, S>(React as never)
    const fetchFn = async () => perms({ 'delete:post': false, 'read:post': true })

    beginRender()
    const loading = usePermissions(fetchFn, [])
    expect(loading.cannot('read', 'post')).toBe(true)
    expect(loading.allowedActions('post')).toEqual([])
    expect(loading.hasAnyOn('post')).toBe(false)

    await flush()
    beginRender()
    const loaded = usePermissions(fetchFn, [])
    expect(loaded.cannot('read', 'post')).toBe(false)
    expect(loaded.cannot('delete', 'post')).toBe(true)
    expect(loaded.allowedActions('post')).toEqual(['read'])
    expect(loaded.hasAnyOn('post')).toBe(true)
  })
})

// Like Vue's, React's hook must expose `refetch`, or a sign-out that moves no dep keeps the old grants.
describe('usePermissions can be refetched the way vue can', () => {
  it('refetch reloads without any deps change', async () => {
    const { React, beginRender, flush } = makeReact()
    const { usePermissions } = createIamAccessControl<A, R, S>(React as never)

    let served: Record<string, boolean> = { 'delete:post': true }
    const fetchFn = async () => perms(served)

    beginRender()
    usePermissions(fetchFn, ['same'])
    await flush()
    beginRender()
    const first = usePermissions(fetchFn, ['same'])
    expect(first.can('delete', 'post')).toBe(true)

    // Revoked server-side with deps unchanged, so only `refetch` can pick it up.
    served = {}
    await first.refetch()
    beginRender()
    expect(usePermissions(fetchFn, ['same']).can('delete', 'post')).toBe(false)
  })

  it('a superseded slow refetch never overwrites a newer one', async () => {
    const { React, beginRender, flush } = makeReact()
    const { usePermissions } = createIamAccessControl<A, R, S>(React as never)

    // Two loads overlap and the earlier resolves last. No deps changed, so no teardown ran; only the run id stops it.
    const gates: ((map: Record<string, boolean>) => void)[] = []
    const fetchFn = () =>
      new Promise<IamClient.PermissionMap<A, R, S>>((resolve) => {
        gates.push((map) => resolve(perms(map)))
      })

    beginRender()
    const hook = usePermissions(fetchFn, ['subject'])
    await flush()
    // Retire the effect's own initial load so the two gates below are the only
    // ones outstanding.
    const releaseInitial = gates.shift()
    expect(releaseInitial).toBeTypeOf('function')
    releaseInitial?.({})
    await flush()

    const slowAlice = hook.refetch()
    const fastBob = hook.refetch()
    const [releaseAlice, releaseBob] = gates
    expect(releaseAlice).toBeTypeOf('function')
    expect(releaseBob).toBeTypeOf('function')

    releaseBob?.({})
    await fastBob
    releaseAlice?.({ 'delete:post': true })
    await slowAlice

    beginRender()
    const after = usePermissions(fetchFn, ['subject'])
    expect(after.can('delete', 'post')).toBe(false)
    expect(after.loading).toBe(false)
  })

  it('a superseded refetch that fails does not put its error on the newer one', async () => {
    const { React, beginRender, flush } = makeReact()
    const { usePermissions } = createIamAccessControl<A, R, S>(React as never)

    let failSlow = (_err: Error): void => {}
    const slow = new Promise<IamClient.PermissionMap<A, R, S>>((_resolve, reject) => {
      failSlow = reject
    })
    const answers = [Promise.resolve(perms({})), slow, Promise.resolve(perms({ 'read:post': true }))]
    const fetchFn = () => answers.shift()!

    beginRender()
    const hook = usePermissions(fetchFn, ['subject'])
    await flush()
    const superseded = hook.refetch()
    await hook.refetch()
    failSlow(new Error('too late'))
    await superseded

    beginRender()
    const after = usePermissions(fetchFn, ['subject'])
    expect(after.error).toBeNull()
    expect(after.can('read', 'post')).toBe(true)
  })

  it('normalises a non-Error rejection rather than typing it as one', async () => {
    const { React, beginRender, flush } = makeReact()
    const { usePermissions } = createIamAccessControl<A, R, S>(React as never)

    // A rejected fetch chain can carry anything; `error` is declared `Error | null`.
    const rejecting = (): Promise<IamClient.PermissionMap<A, R, S>> => Promise.reject('gateway said no')

    beginRender()
    usePermissions(rejecting, ['x'])
    await flush()
    beginRender()
    const failed = usePermissions(rejecting, ['x'])
    expect(failed.error).toBeInstanceOf(Error)
    expect(failed.error?.message).toBe('gateway said no')
  })
})

// The fake React above runs no commit, so these two use React itself: what reaches the screen is a commit.
describe("usePermissions with React itself: a commit never shows another subject's map", () => {
  afterEach(cleanup)
  const h = RealReact.createElement
  const settle = () => act(async () => await new Promise((r) => setTimeout(r, 0)))

  it('the first commit after the deps change is loading and grants nothing', async () => {
    const { usePermissions } = createIamAccessControl<A, R, S>(RealReact)
    let releaseBob = (): void => {}
    const fetchFor = (user: string) => (): Promise<IamClient.PermissionMap<A, R, S>> =>
      user === 'bob'
        ? new Promise((r) => {
            releaseBob = () => r(perms({}))
          })
        : Promise.resolve(perms({ 'delete:post': true }))
    const commits: string[] = []
    function Page({ user }: { user: string }) {
      const { can, loading } = usePermissions(fetchFor(user), [user])
      // A layout effect runs for every commit, before any passive effect, so this sees what each commit showed.
      RealReact.useLayoutEffect(() => {
        commits.push(`${user}: loading=${loading} delete=${can('delete', 'post')}`)
      })
      return null
    }

    const { rerender } = render(h(Page, { user: 'alice' }))
    await settle()
    expect(commits.at(-1)).toBe('alice: loading=false delete=true')

    commits.length = 0
    await act(async () => rerender(h(Page, { user: 'bob' })))
    expect(commits, "no commit made for bob may show alice's grant").toEqual([
      'bob: loading=true delete=false',
      'bob: loading=true delete=false',
    ])
    await act(async () => releaseBob())
    expect(commits.at(-1)).toBe('bob: loading=false delete=false')
  })

  // With `deps: []` the hook cannot see the user change, so the app calls refetch() itself. Child effects and every
  // layout effect run before the hook's own passive effect, so the fetcher must already be stored when they run.
  for (const where of ['a child passive effect', 'a child layout effect'] as const) {
    it(`a refetch() from ${where} on a user change loads the new user's map`, async () => {
      const { usePermissions } = createIamAccessControl<A, R, S>(RealReact)
      const served: Record<string, Record<string, boolean>> = { alice: { 'delete:post': true }, bob: {} }
      const fetches: string[] = []
      const fetchFor = (user: string) => async () => {
        fetches.push(user)
        return perms(served[user] ?? {})
      }
      const commits: string[] = []
      const useWhere = where === 'a child layout effect' ? RealReact.useLayoutEffect : RealReact.useEffect
      function Reload({ user, refetch }: { user: string; refetch: () => Promise<void> }) {
        const [first] = RealReact.useState(user)
        useWhere(() => {
          if (user !== first) void refetch()
        }, [user])
        return null
      }
      function Screen({ user }: { user: string }) {
        const { can, loading, refetch } = usePermissions(fetchFor(user), [])
        RealReact.useLayoutEffect(() => {
          commits.push(`${user}: ${loading ? 'loading' : `delete=${can('delete', 'post')}`}`)
        })
        return h(Reload, { refetch, user })
      }

      const { rerender } = render(h(Screen, { user: 'alice' }))
      await settle()
      expect(commits.at(-1)).toBe('alice: delete=true')

      commits.length = 0
      await act(async () => rerender(h(Screen, { user: 'bob' })))
      await settle()
      expect(fetches, "the refetch ran bob's fetcher").toEqual(['alice', 'bob'])
      // The first commit for bob is the render before any refetch: `deps: []` gives the hook no sign of the change.
      expect(commits.slice(1), "no commit after the refetch shows alice's grant").not.toContain('bob: delete=true')
      expect(commits.at(-1)).toBe('bob: delete=false')
    })
  }

  it("a refetch() during a pending account switch reloads the committed account's map", async () => {
    const { usePermissions } = createIamAccessControl<A, R, S>(RealReact)
    const served: Record<string, Record<string, boolean>> = {
      alice: { 'read:post': true },
      bob: { 'delete:post': true, 'read:post': true },
    }
    const fetches: string[] = []
    const fetchFor = (user: string) => async () => {
      fetches.push(user)
      return perms(served[user] ?? {})
    }
    let screenRefetch: () => Promise<void> = async () => undefined
    let screen = ''
    function Toolbar({ user }: { user: string }) {
      const { can, loading, refetch } = usePermissions(fetchFor(user), [user])
      RealReact.useLayoutEffect(() => {
        screenRefetch = refetch
        screen = `${user}: ${loading ? 'loading' : `delete=${can('delete', 'post')}`}`
      })
      return null
    }
    // The new account's page suspends, so React keeps the switch pending and alice's screen committed.
    let bobPage = false
    let releasePage = (): void => {}
    const page = new Promise<void>((r) => {
      releasePage = () => {
        bobPage = true
        r()
      }
    })
    function Page({ user }: { user: string }) {
      if (user === 'bob' && !bobPage) throw page
      return null
    }
    let switchTo = (_user: string): void => {}
    function App() {
      const [user, setUser] = RealReact.useState('alice')
      const [, startTransition] = RealReact.useTransition()
      switchTo = (next) => startTransition(() => setUser(next))
      return h(
        RealReact.Fragment,
        null,
        h(Toolbar, { user }),
        h(RealReact.Suspense, { fallback: null }, h(Page, { user })),
      )
    }

    render(h(App))
    await settle()
    expect(screen).toBe('alice: delete=false')

    await act(async () => switchTo('bob'))
    await settle()
    expect(screen, 'the switch is still pending').toBe('alice: delete=false')

    await act(async () => await screenRefetch())
    await settle()
    expect(fetches, "the refetch ran alice's fetcher, not the pending render's").toEqual(['alice', 'alice'])
    expect(screen, "alice's screen never shows bob's grant").toBe('alice: delete=false')

    await act(async () => releasePage())
    await settle()
    expect(screen).toBe('bob: delete=true')
  })
})
