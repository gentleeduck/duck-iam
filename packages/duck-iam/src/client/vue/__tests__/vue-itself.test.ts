// @vitest-environment jsdom
import { describe, expect, it } from 'vitest'
import {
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

// The client knows no Vue types, so it returns its components as `unknown`.
const Can = access.Can as ReturnType<typeof defineComponent>
const Cannot = access.Cannot as ReturnType<typeof defineComponent>

describe('createIamVueAccess with Vue itself', () => {
  const render = (component: typeof Can, props: Record<string, string>): Promise<string> => {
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

  it('update() answers until the source gives another map, and then the source wins', () => {
    const source = shallowRef<Record<string, boolean>>(ALICE)
    const state = provided(source)
    const allowed = computed(() => state.can('manage', 'team'))
    state.update({ 'manage:team': false })
    expect(allowed.value).toBe(false)
    source.value = { 'manage:team': true }
    expect(allowed.value).toBe(true)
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
