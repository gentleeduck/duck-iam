import { describe, expect, it } from 'vitest'
import { computed, createSSRApp, defineComponent, h, inject, provide, ref } from 'vue'
import { renderToString } from 'vue/server-renderer'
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
