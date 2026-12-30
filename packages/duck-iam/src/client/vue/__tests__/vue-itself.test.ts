// @vitest-environment jsdom
import { describe, expect, expectTypeOf, it } from 'vitest'
import {
  type Component,
  computed,
  createApp,
  createSSRApp,
  defineComponent,
  h,
  inject,
  nextTick,
  provide,
  reactive,
  ref,
  shallowRef,
} from 'vue'
import { renderToString } from 'vue/server-renderer'
import { hasIamErrorCode } from '../../../core/errors'
import { createIamVueAccess } from '../index'

// The other tests hand the client a stand-in for Vue. These hand it Vue, so the type check fails too when one of
// Vue's functions no longer fits what the client asks for.
const access = createIamVueAccess({ computed, defineComponent, h, inject, provide, ref })

// Vue components, which `h()` and a template take as they are.
const { Can, Cannot } = access

describe('createIamVueAccess with Vue itself', () => {
  const render = (
    component: typeof Can,
    props: { action: string; resource: string; scope?: string },
  ): Promise<string> => {
    const slots = { default: () => 'the button', fallback: () => 'the fallback' }
    const app = createSSRApp({ render: () => h('p', [h(component, props, slots)]) })
    app.use(access.createAccessPlugin({ '@org-1:delete:post': true, 'read:post': true }))
    return renderToString(app)
  }

  it('Can renders its slot when allowed and the fallback when not', async () => {
    expect(await render(Can, { action: 'read', resource: 'post' })).toContain('the button')
    expect(await render(Can, { action: 'delete', resource: 'post' })).toContain('the fallback')
    expect(await render(Can, { action: 'delete', resource: 'post', scope: 'org-1' })).toContain('the button')
  })

  it('Cannot renders its slot only when denied', async () => {
    expect(await render(Cannot, { action: 'read', resource: 'post' })).not.toContain('the button')
    expect(await render(Cannot, { action: 'delete', resource: 'post' })).toContain('the button')
  })

  it('useAccess reads what a parent provided', async () => {
    const Child = defineComponent({
      setup() {
        const { can } = access.useAccess()
        return () => (can('read', 'post') ? 'yes' : 'no')
      },
    })
    const Parent = defineComponent({
      setup() {
        access.provideAccess({ 'read:post': true })
        return () => h(Child)
      },
    })
    expect(await renderToString(createSSRApp(Parent))).toContain('yes')
  })

  it('an update reaches what was computed from can()', () => {
    const state = access.createAccessState({ 'read:post': true })
    const allowed = computed(() => state.can('read', 'post'))
    expect(allowed.value).toBe(true)
    state.update({})
    expect(allowed.value).toBe(false)
  })

  it('needs only the four functions it calls', () => {
    expect(() => createIamVueAccess({ defineComponent, inject, provide, ref })).not.toThrow()
  })

  // The type check is the point, which `check-types` runs: `h(Can, props, slots)` and a template take the components
  // with no cast, and check their props against the actions and resources the binding was built for.
  it('types Can and Cannot as components whose props are the permission', () => {
    const typed = createIamVueAccess<'read' | 'delete', 'post', 'org-1'>({ defineComponent, inject, provide, ref })
    expectTypeOf(typed.Can).toExtend<Component>()
    expectTypeOf(typed.Cannot).toExtend<Component>()
    const slots = { default: () => 'the button', fallback: () => 'the fallback' }
    expect(h(typed.Can, { action: 'delete', resource: 'post', scope: 'org-1' }, slots).type).toBe(typed.Can)
    expect(h(typed.Cannot, { action: 'read', resource: 'post', resourceId: 'p1' }, slots).type).toBe(typed.Cannot)
    // @ts-expect-error an action the binding was not built for
    h(typed.Can, { action: 'write', resource: 'post' }, slots)
    // @ts-expect-error a permission names its resource
    h(typed.Cannot, { action: 'read' }, slots)
    // What a template checks its attributes against.
    expectTypeOf<InstanceType<typeof typed.Can>['$props']>().toHaveProperty('action').toEqualTypeOf<'read' | 'delete'>()
    expectTypeOf<InstanceType<typeof typed.Can>['$props']>()
      .toHaveProperty('scope')
      .toEqualTypeOf<'org-1' | undefined>()
  })
})

// vue.mdx's provideAccess sample takes the map from a prop. Vue reuses the component when only a prop changes (a
// route param, a "view as" switch), so a map read once keeps answering for the first subject.
describe('provideAccess follows the source it is given', () => {
  const ALICE = { 'delete:post': true, 'manage:team': true }
  const BOB = { 'delete:post': false, 'manage:team': false }

  /** Runs provideAccess in a mounted component's setup, where Vue lets it provide, and hands back the state. */
  function provided(source: Parameters<typeof access.provideAccess>[0]): ReturnType<typeof access.provideAccess> {
    let state: ReturnType<typeof access.provideAccess> | undefined
    createApp(
      defineComponent({
        setup() {
          state = access.provideAccess(source)
          return () => null
        },
      }),
    ).mount(document.createElement('div'))
    if (state === undefined) throw new Error('setup did not run')
    return state
  }

  it('a getter over a prop follows the parent passing another subject', async () => {
    const subject = ref<'alice' | 'bob'>('alice')
    const seen: string[] = []
    const Inner = defineComponent({
      setup() {
        const { can } = access.useAccess()
        return () => {
          seen.push(`${subject.value}: delete=${can('delete', 'post')}`)
          return null
        }
      },
    })
    const SubjectView = defineComponent({
      props: { permissions: { required: true, type: Object } },
      setup(props: { permissions: Record<string, boolean> }) {
        access.provideAccess(() => props.permissions)
        return () => h(Inner)
      },
    })
    const app = createApp({
      render: () => h(SubjectView, { permissions: subject.value === 'alice' ? ALICE : BOB }),
    })
    app.mount(document.createElement('div'))
    expect(seen.at(-1)).toBe('alice: delete=true')
    subject.value = 'bob'
    await nextTick()
    expect(seen.at(-1), "the subtree answers from bob's map once the prop changes").toBe('bob: delete=false')
    app.unmount()
  })

  it('a ref is followed when its value is replaced', () => {
    const source = shallowRef<Record<string, boolean>>(ALICE)
    const state = provided(source)
    const allowed = computed(() => state.can('delete', 'post'))
    expect(allowed.value).toBe(true)
    source.value = BOB
    expect(allowed.value).toBe(false)
  })

  it('a reactive object is followed when it changes in place, a key added or set false', () => {
    const source = reactive<Record<string, boolean>>({ 'read:post': true })
    const state = provided(source)
    const del = computed(() => state.can('delete', 'post'))
    const read = computed(() => state.can('read', 'post'))
    expect([del.value, read.value]).toEqual([false, true])
    source['delete:post'] = true
    source['read:post'] = false
    expect([del.value, read.value]).toEqual([true, false])
  })

  it('still holds a frozen copy: a write through permissions.value is no grant', () => {
    const state = provided(() => ({ 'read:post': true }))
    expect(Reflect.set(state.permissions.value, 'delete:post', true)).toBe(false)
    expect(state.can('delete', 'post')).toBe(false)
  })

  it('once the source reruns, update() only narrows: its deny still wins, and a new update() lifts it', () => {
    const source = shallowRef<Record<string, boolean>>(ALICE)
    const state = provided(source)
    const allowed = computed(() => state.can('manage', 'team'))
    state.update({ 'manage:team': false })
    expect(allowed.value).toBe(false)
    source.value = { 'manage:team': true }
    expect(allowed.value).toBe(false)
    state.update({ 'manage:team': true })
    expect(allowed.value).toBe(true)
  })

  // SECURITY: a map fetched for one subject that lands after the source moved to the next applied in full to the next,
  // until the source ran again. Handed the revision read when the fetch started, update() takes it as the earlier
  // subject's: it narrows the new source and grants nothing of its own.
  it('a late update() handed the revision its fetch started at grants nothing to the next subject', () => {
    const source = shallowRef<Record<string, boolean>>(ALICE)
    const state = provided(source)
    const del = computed(() => state.can('delete', 'post'))
    const manage = computed(() => state.can('manage', 'team'))
    const since = state.revision()
    source.value = { 'delete:post': true, 'manage:team': false }
    // Alice's answer lands now.
    state.update({ 'delete:post': true, 'manage:team': true }, since)
    expect([del.value, manage.value]).toEqual([true, false])
    // A revoke in it still holds.
    state.update({ 'delete:post': false, 'manage:team': true }, since)
    expect([del.value, manage.value]).toEqual([false, false])
  })

  it('control: an update() handed the current revision applies in full', () => {
    const source = shallowRef<Record<string, boolean>>(BOB)
    const state = provided(source)
    const manage = computed(() => state.can('manage', 'team'))
    state.update({ 'manage:team': true }, state.revision())
    expect(manage.value).toBe(true)
  })

  it('a grant update() added for one subject is gone when the getter returns the same map object for the next', () => {
    // A store that reuses one record, or a shared mutable map: both subjects get the very same object.
    const shared: Record<string, boolean> = { 'read:post': true }
    const subject = ref('alice')
    const state = provided(() => {
      void subject.value
      return shared
    })
    const create = computed(() => state.can('create', 'post'))
    const read = computed(() => state.can('read', 'post'))
    state.update({ 'create:post': true, 'read:post': true })
    expect([create.value, read.value]).toEqual([true, true])
    subject.value = 'bob'
    expect([create.value, read.value]).toEqual([false, true])
  })

  // Vue does not cache a computed during SSR, so each read after a write builds the source's map again.
  it('under SSR an update() that narrows the map holds for the render', async () => {
    const map = { 'delete:post': true }
    for (const source of [() => map, () => ({ ...map })]) {
      const Child = defineComponent({
        setup() {
          const { can } = access.useAccess()
          return () => (can('delete', 'post') ? 'child allowed' : 'child denied')
        },
      })
      const App = defineComponent({
        setup() {
          const state = access.provideAccess(source)
          state.update({})
          return () => h('p', [state.can('delete', 'post') ? 'allowed' : 'denied', ' ', h(Child)])
        },
      })
      expect(await renderToString(createSSRApp(App))).toBe('<p>denied child denied</p>')
    }
  })

  it('an update() holds when the getter builds an equal map on every read', () => {
    const map = { 'delete:post': true }
    const state = provided(() => ({ ...map }))
    state.update({})
    expect([state.can('delete', 'post'), state.can('delete', 'post')]).toEqual([false, false])

    // A stand-in whose computed is not cached at all calls the getter on every read.
    const uncached = createIamVueAccess({
      computed: <T>(getter: () => T) => ({
        get value() {
          return getter()
        },
      }),
      defineComponent,
      inject: () => undefined,
      provide: () => undefined,
      ref: <T>(value: T) => ({ value }),
    })
    const shimmed = uncached.provideAccess(() => ({ ...map }))
    shimmed.update({})
    expect([shimmed.can('delete', 'post'), shimmed.can('delete', 'post')]).toEqual([false, false])
  })

  it('after update(), every later map from the source is granted only where the update grants too', () => {
    const first = { 'manage:team': true, 'read:post': true }
    const source = shallowRef<Record<string, boolean>>(first)
    const state = provided(source)
    const can = (action: string, resource: string) => computed(() => state.can(action as never, resource as never))
    const manage = can('manage', 'team')
    const read = can('read', 'post')
    const create = can('create', 'post')
    state.update({ 'read:post': true, 'create:post': true })
    expect([manage.value, read.value, create.value]).toEqual([false, true, true])
    // The grant the update added beyond the source lasts only until the source reruns.
    source.value = { ...first }
    expect([manage.value, read.value, create.value]).toEqual([false, true, false])
    source.value = { 'create:post': true, 'manage:team': true }
    expect([manage.value, read.value, create.value]).toEqual([false, false, true])

    const live = reactive<Record<string, boolean>>({ 'manage:team': true })
    const followed = provided(live)
    const liveAllowed = computed(() => followed.can('manage', 'team'))
    followed.update({})
    expect(liveAllowed.value).toBe(false)
    live['read:post'] = true
    expect(liveAllowed.value).toBe(false)
  })

  it('a plain map is still read once, as before', () => {
    const map: Record<string, boolean> = { 'read:post': true }
    const state = provided(map)
    map['delete:post'] = true
    expect(state.can('delete', 'post')).toBe(false)
  })

  it('throws, rather than read the source once, when built without computed', () => {
    const bare = createIamVueAccess({ defineComponent, inject, provide, ref })
    const Host = defineComponent({
      setup() {
        bare.provideAccess(() => ALICE)
        return () => null
      },
    })
    let caught: unknown
    const app = createApp(Host)
    app.config.errorHandler = (err) => {
      caught = err
    }
    app.mount(document.createElement('div'))
    expect(hasIamErrorCode(caught, 'IAM_CLIENT_VUE_COMPUTED_MISSING')).toBe(true)
    app.unmount()
  })
})

// SECURITY: usePermissions showed one loading map while it loaded and after a failed load, and it was not frozen, so
// a key written into it once read as granted during every later load, the next user's included.
describe('usePermissions shows a map no write can grant through while it loads', () => {
  it('a write into the loading map is refused, and the next load and a failed one show none', async () => {
    let answer: (map: Record<string, boolean>) => void = () => {}
    let fail: (err: Error) => void = () => {}
    let calls = 0
    const state = access.usePermissions(
      () =>
        new Promise((resolve, reject) => {
          calls++
          answer = resolve
          fail = reject
        }),
    )
    const loadingMap = state.permissions.value as Record<string, boolean>
    expect(Object.isFrozen(loadingMap)).toBe(true)
    // A module is strict, so a write into a frozen map throws.
    expect(() => {
      loadingMap['delete:post'] = true
    }).toThrow(TypeError)
    expect(state.can('delete', 'post')).toBe(false)
    answer({ 'read:post': true })
    await nextTick()
    await Promise.resolve()
    void state.refetch()
    expect(state.can('delete', 'post')).toBe(false)
    fail(new Error('offline'))
    await Promise.resolve()
    await nextTick()
    expect(state.can('delete', 'post')).toBe(false)
    expect(calls).toBe(2)
  })
})
