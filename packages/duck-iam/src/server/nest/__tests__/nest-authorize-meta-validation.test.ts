// Nest loads `reflect-metadata`, so these run with it, as an app does.
import '@nestjs/common'
import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine'
import { IAM_ACCESS_METADATA_KEY, IamAuthorize, iamNestAccessGuard } from '../index'

// SECURITY: absent `@IamAuthorize` metadata allows, but present-and-unreadable metadata is denied and reported
// through `onError`, so a broken decorator closes the route instead of opening it.
function makeEngine() {
  const adapter = new IamMemoryAdapter({
    assignments: { u1: ['viewer'] },
    roles: [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }],
  })
  return new IamEngine({ adapter, cacheTTL: 0 })
}

/** A handler carrying `value` as `__accessMeta`, however malformed. */
function handlerWith(value: unknown): object {
  const fn = function handler() {
    return null
  }
  Object.defineProperty(fn, '__accessMeta', { configurable: true, value, writable: true })
  return fn
}

function makeCtx(handler: object) {
  return {
    getHandler: () => handler,
    switchToHttp: () => ({
      getRequest: () => ({ headers: {}, method: 'GET', params: {}, path: '/posts', user: { id: 'u1' } }),
    }),
  }
}

describe('a handler decorated with unreadable metadata is denied, not allowed', () => {
  // Falsy junk must not read as "no decorator", and truthy junk must not reach a check on unvalidated fields.
  const UNREADABLE: [string, unknown][] = [
    ['null', null],
    ['false', false],
    ['zero', 0],
    ['empty string', ''],
    ['a string', 'read'],
    ['a number', 42],
    ['an array', ['read']],
    ['action as a number', { action: 1 }],
    ['resource as an object', { resource: {} }],
    ['scope as a number', { scope: 7 }],
    ['infer as a string', { infer: 'true' }],
    ['infer as 1', { infer: 1 }],
  ]

  it.each(UNREADABLE)('%s is refused', async (_label, value) => {
    const guard = iamNestAccessGuard(makeEngine())
    expect(await guard(makeCtx(handlerWith(value)))).toBe(false)
  })

  it('the refusal reaches onError with a message naming the package', async () => {
    const onError = vi.fn((_err: Error, _request: unknown) => false)
    const guard = iamNestAccessGuard(makeEngine(), { onError })
    await guard(makeCtx(handlerWith(null)))
    expect(onError).toHaveBeenCalledTimes(1)
    expect(String(onError.mock.calls[0]?.[0])).toContain('@gentleduck/iam:nest')
  })

  // SECURITY: an array is an object, and passed the field checks as `{}` would, so it was checked as `read` on
  // `unknown` and denied without a word, where the docs promise `onError`.
  it.each([
    ['an empty array', []],
    ['an array of actions', ['read']],
    ['an array carrying action and resource fields', Object.assign(['x'], { action: 'read', resource: 'post' })],
  ])('%s reaches onError, and the engine is never consulted', async (_label, value) => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    const onError = vi.fn((_err: Error, _request: unknown) => false)
    expect(await iamNestAccessGuard(engine, { onError })(makeCtx(handlerWith(value)))).toBe(false)
    expect(onError).toHaveBeenCalledTimes(1)
    expect(can).not.toHaveBeenCalled()
  })

  // SECURITY: an `onError` that answers `true`, to let requests through while the store is down, also let every
  // request to a route with a broken decorator through unchecked, signed-out ones included.
  it.each(UNREADABLE)(
    '%s is refused whatever onError answers, and onError still hears of it',
    async (_label, value) => {
      const onError = vi.fn((_err: Error, _request: unknown) => true)
      const guard = iamNestAccessGuard(makeEngine(), { onError })
      expect(await guard(makeCtx(handlerWith(value)))).toBe(false)
      expect(onError).toHaveBeenCalledOnce()
      expect(String(onError.mock.calls[0]?.[0])).toContain('not readable')
    },
  )

  it('a signed-out request to such a route is refused whatever onError answers', async () => {
    const guard = iamNestAccessGuard(makeEngine(), { getUserId: () => null, onError: () => true })
    expect(await guard(makeCtx(handlerWith(null)))).toBe(false)
  })

  it('the engine is never consulted for an unreadable handler', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    const guard = iamNestAccessGuard(engine)
    await guard(makeCtx(handlerWith({ scope: 7 })))
    expect(can).not.toHaveBeenCalled()
  })
})

// SECURITY: a decorator that wraps the method hands Nest another function. One that copies the Reflect metadata, as
// the common ones do, must not open the route.
describe('a handler that another decorator wrapped is still checked', () => {
  function wrapped(action: string): object {
    const original = function handler() {
      return null
    }
    IamAuthorize({ action, resource: 'post' })({}, 'route', { configurable: true, value: original, writable: true })
    const wrapper = function handler() {
      return original()
    }
    for (const key of Reflect.getMetadataKeys(original)) {
      Reflect.defineMetadata(key, Reflect.getMetadata(key, original), wrapper)
    }
    return wrapper
  }

  it.each([
    ['read', true],
    ['delete', false],
  ])('a viewer asking to %s: %s', async (action, answer) => {
    expect(await iamNestAccessGuard(makeEngine())(makeCtx(wrapped(action)))).toBe(answer)
  })
})

describe('the pass-through and readable cases are untouched', () => {
  it('a handler with no metadata at all still passes', async () => {
    const guard = iamNestAccessGuard(makeEngine())
    const bare = function handler() {
      return null
    }
    expect(await guard(makeCtx(bare))).toBe(true)
  })

  it('an explicit `undefined` counts as no decorator, not as junk', async () => {
    // What an unset reflect key answers, and indistinguishable from absent.
    const guard = iamNestAccessGuard(makeEngine())
    expect(await guard(makeCtx(handlerWith(undefined)))).toBe(true)
  })

  it('a valid meta still decides on its merits - allow', async () => {
    const guard = iamNestAccessGuard(makeEngine())
    expect(await guard(makeCtx(handlerWith({ action: 'read', resource: 'post' })))).toBe(true)
  })

  it('a valid meta still decides on its merits - deny', async () => {
    const guard = iamNestAccessGuard(makeEngine())
    expect(await guard(makeCtx(handlerWith({ action: 'delete', resource: 'post' })))).toBe(false)
  })

  it('an empty object is readable - every field is optional', async () => {
    const guard = iamNestAccessGuard(makeEngine())
    // Defaults to `read` on `unknown`, which the viewer does not hold.
    expect(await guard(makeCtx(handlerWith({})))).toBe(false)
  })

  it('extra keys alongside valid ones are not a reason to refuse', async () => {
    const guard = iamNestAccessGuard(makeEngine())
    expect(await guard(makeCtx(handlerWith({ action: 'read', mine: 1, resource: 'post' })))).toBe(true)
  })

  it('a prototype-inherited __accessMeta is read, and validated like any other', async () => {
    // `'__accessMeta' in handler` walks the prototype chain, so inherited junk is refused like any other.
    const proto = { __accessMeta: null }
    const fn = Object.setPrototypeOf(function handler() {
      return null
    }, proto)
    const guard = iamNestAccessGuard(makeEngine())
    expect(await guard(makeCtx(fn))).toBe(false)
  })
})

// SECURITY: two `@IamAuthorize` on one handler kept only the one applied last, the top one, and the other requirement
// was dropped without a word. The second is refused when the class is defined, so the app does not start with it.
describe('a handler takes one @IamAuthorize', () => {
  const descriptorOf = (fn: () => null) => ({ configurable: true, value: fn, writable: true })

  it('refuses a second one on the same handler, naming it', () => {
    const fn = () => null
    const descriptor = descriptorOf(fn)
    IamAuthorize({ action: 'read', resource: 'post' })({}, 'route', descriptor)
    let thrown: unknown
    try {
      IamAuthorize({ action: 'delete', resource: 'post' })({}, 'route', descriptor)
    } catch (err) {
      thrown = err
    }
    expect(thrown).toMatchObject({
      code: 'IAM_SERVER_OPTION_INVALID',
      meta: { fn: 'IamAuthorize', framework: 'nest', option: 'meta', reason: 'decorated-twice' },
    })
    expect((thrown as { meta: { detail: string } }).meta.detail).toContain('route')
  })

  it('refuses it as TypeScript applies stacked decorators, to the one descriptor, the bottom one first', () => {
    // What `__decorate` does for `@IamAuthorize(a) @IamAuthorize(b) route() {}` on a class.
    class Controller {
      route() {
        return null
      }
    }
    const descriptor = Object.getOwnPropertyDescriptor(Controller.prototype, 'route') as PropertyDescriptor
    const stacked = [
      IamAuthorize({ action: 'delete', resource: 'post' }),
      IamAuthorize({ action: 'read', resource: 'post' }),
    ]
    expect(() => {
      for (const decorate of stacked.reverse()) decorate(Controller.prototype, 'route', descriptor)
    }).toThrow(expect.objectContaining({ code: 'IAM_SERVER_OPTION_INVALID' }))
  })

  // SECURITY: a logging or caching decorator between the two hands on a new function that carries the Reflect entry
  // but no own `__accessMeta`, so the second was taken and only it was checked.
  it('refuses a second one when a decorator between them wrapped the method and copied its Reflect metadata', () => {
    const original = () => null
    const descriptor: PropertyDescriptor = { configurable: true, value: original, writable: true }
    IamAuthorize({ action: 'read', resource: 'post' })({}, 'route', descriptor)
    const wrapper = () => original()
    for (const key of Reflect.getMetadataKeys(original)) {
      Reflect.defineMetadata(key, Reflect.getMetadata(key, original), wrapper)
    }
    descriptor.value = wrapper
    expect(() => IamAuthorize({ action: 'delete', resource: 'post' })({}, 'route', descriptor)).toThrow(
      expect.objectContaining({
        code: 'IAM_SERVER_OPTION_INVALID',
        meta: expect.objectContaining({ reason: 'decorated-twice' }),
      }),
    )
  })

  it('control: one on each of two handlers, and one on an override, are each kept', async () => {
    class Base {
      route() {
        return null
      }
    }
    class Child extends Base {
      override route() {
        return null
      }
    }
    for (const [cls, action] of [
      [Base, 'read'],
      [Child, 'delete'],
    ] as const) {
      const descriptor = Object.getOwnPropertyDescriptor(cls.prototype, 'route') as PropertyDescriptor
      IamAuthorize({ action, resource: 'post' })(cls.prototype, 'route', descriptor)
    }
    const guard = iamNestAccessGuard(makeEngine())
    expect(await guard(makeCtx(Base.prototype.route))).toBe(true)
    expect(await guard(makeCtx(Child.prototype.route))).toBe(false)
  })
})

// SECURITY: `{ actions: 'approve', resource: 'invoice' }` read as no action, which falls back to the one the method
// implies, so a user who may create an invoice approved one. A key one slip away from the four the guard reads is
// refused. Other keys stay the app's own, as the docs promise.
describe('a near miss of a key the guard reads is refused', () => {
  const descriptorOf = () => ({ configurable: true, value: () => null, writable: true })

  it.each([
    ['actions', 'action', { actions: 'approve', resource: 'invoice' }],
    ['Action', 'action', { Action: 'approve', resource: 'invoice' }],
    ['acton', 'action', { acton: 'approve', resource: 'invoice' }],
    ['resources', 'resource', { action: 'approve', resources: 'invoice' }],
    ['type', 'resource', { action: 'approve', type: 'invoice' }],
    ['resourceType', 'resource', { action: 'approve', resourceType: 'invoice' }],
    ['scopes', 'scope', { action: 'approve', resource: 'invoice', scopes: 'org-1' }],
    ['Infer', 'infer', { Infer: true }],
  ])('@IamAuthorize refuses %s when the handler is decorated, naming %s', (key, meant, meta) => {
    let thrown: unknown
    try {
      IamAuthorize(meta as never)({}, 'approve', descriptorOf())
    } catch (err) {
      thrown = err
    }
    expect(thrown).toMatchObject({
      code: 'IAM_SERVER_OPTION_INVALID',
      meta: { fn: 'IamAuthorize', framework: 'nest', option: key, reason: 'unknown-option' },
    })
    expect((thrown as { meta: { detail: string } }).meta.detail).toContain(`"${meant}"`)
  })

  // SECURITY: two letters swapped is a slip as common as one letter off, and `{ actoin: 'approve' }` kept in a constant,
  // which TypeScript does not refuse, fell back to the method's action the same way.
  it.each([
    ['actoin', 'action', { actoin: 'approve', resource: 'invoice' }],
    ['cation', 'action', { cation: 'approve', resource: 'invoice' }],
    ['actino', 'action', { actino: 'approve', resource: 'invoice' }],
    ['resoruce', 'resource', { action: 'approve', resoruce: 'invoice' }],
    ['ersource', 'resource', { action: 'approve', ersource: 'invoice' }],
    ['socpe', 'scope', { action: 'approve', resource: 'invoice', socpe: 'org-1' }],
    ['ifner', 'infer', { ifner: true }],
    ['Actoin', 'action', { Actoin: 'approve', resource: 'invoice' }],
  ])('@IamAuthorize refuses %s, two letters swapped, naming %s', (key, meant, meta) => {
    let thrown: unknown
    try {
      IamAuthorize(meta as never)({}, 'approve', descriptorOf())
    } catch (err) {
      thrown = err
    }
    expect(thrown).toMatchObject({
      code: 'IAM_SERVER_OPTION_INVALID',
      meta: { fn: 'IamAuthorize', framework: 'nest', option: key, reason: 'unknown-option' },
    })
    expect((thrown as { meta: { detail: string } }).meta.detail).toContain(`"${meant}"`)
  })

  it('the guard denies such metadata set by hand, through onError', async () => {
    const onError = vi.fn(() => false)
    const guard = iamNestAccessGuard(makeEngine(), { onError })
    // Read as no action, GET falls back to `read`, which the viewer holds.
    expect(await guard(makeCtx(handlerWith({ actions: 'read', resource: 'post' })))).toBe(false)
    expect(onError).toHaveBeenCalledOnce()
  })

  it('the guard denies a swapped key set by hand, through onError', async () => {
    const onError = vi.fn(() => false)
    const guard = iamNestAccessGuard(makeEngine(), { onError })
    expect(await guard(makeCtx(handlerWith({ actoin: 'read', resource: 'post' })))).toBe(false)
    expect(onError).toHaveBeenCalledOnce()
  })

  it.each([
    ['two swaps', 'catoin'],
    ['a swap and a change', 'actoim'],
    ['letters swapped that are not side by side', 'tcaion'],
  ])('control: %s is no near miss, so %s stays a key of the app’s own', async (_label, key) => {
    const meta = { action: 'read', [key]: 1, resource: 'post' }
    expect(() => IamAuthorize(meta as never)({}, 'read', descriptorOf())).not.toThrow()
  })

  // A key one slip away from one the guard reads can only stand in for it when that one is missing: beside a set
  // `action`, an app's own `actsOn` changes nothing the guard reads, and refusing it kept such an app from starting.
  it.each([
    ['actsOn', { action: 'read', actsOn: 'owner', resource: 'post' }],
    ['actions', { action: 'read', actions: ['read', 'list'], resource: 'post' }],
    ['Action', { action: 'read', Action: 'Read', resource: 'post' }],
    ['type', { action: 'read', resource: 'post', type: 'owned' }],
    ['resourceType', { action: 'read', resource: 'post', resourceType: 'blog' }],
    ['scopes', { action: 'read', resource: 'post', scope: 'org-1', scopes: ['org-1'] }],
    ['Infer', { action: 'read', Infer: 'yes', infer: false, resource: 'post' }],
  ])(
    'keeps %s when the key it is one slip from is set, and the guard reads the rest as without it',
    async (key, meta) => {
      expect(() => IamAuthorize(meta as never)({}, 'read', descriptorOf())).not.toThrow()
      const without: Record<string, unknown> = { ...meta }
      delete without[key]
      const onError = vi.fn(() => false)
      const guard = iamNestAccessGuard(makeEngine(), { onError })
      expect(await guard(makeCtx(handlerWith(meta)))).toBe(await guard(makeCtx(handlerWith(without))))
      expect(onError).not.toHaveBeenCalled()
    },
  )

  it('takes a key set as the guard reads it, so an action held in a getter of a class counts', async () => {
    class Meta {
      actsOn = 'owner'
      resource = 'post'
      get action(): string {
        return 'read'
      }
    }
    expect(() => IamAuthorize(new Meta() as never)({}, 'read', descriptorOf())).not.toThrow()
    expect(await iamNestAccessGuard(makeEngine())(makeCtx(handlerWith(new Meta())))).toBe(true)
  })

  // Under `infer: true` the guard reads neither `action` nor `resource`: the method's action and the inferred type apply
  // however they are spelled, so a key near one of them changes nothing.
  it.each([
    ['actsOn', { infer: true, actsOn: 'owner' }],
    ['Action', { Action: 'x', infer: true }],
    ['type', { infer: true, type: 'own' }],
    ['resourceType', { infer: true, resourceType: 'blog' }],
  ])('keeps %s under infer: true, and the guard reads the rest as without it', async (key, meta) => {
    expect(() => IamAuthorize(meta as never)({}, 'read', descriptorOf())).not.toThrow()
    const without: Record<string, unknown> = { ...meta }
    delete without[key]
    const onError = vi.fn(() => false)
    const guard = iamNestAccessGuard(makeEngine(), { onError })
    expect(await guard(makeCtx(handlerWith(meta)))).toBe(await guard(makeCtx(handlerWith(without))))
    expect(onError).not.toHaveBeenCalled()
  })

  // SECURITY: `scope` and `infer` are read under `infer: true` too, so a slip on one of them is refused there as well.
  it.each([
    ['scopes', 'scope', { infer: true, scopes: 'org-1' }],
    ['Infer', 'infer', { action: 'approve', Infer: true, resource: 'invoice' }],
  ])('still refuses %s, a near miss of %s, which the guard reads under infer as well', (key, meant, meta) => {
    let thrown: unknown
    try {
      IamAuthorize(meta as never)({}, 'approve', descriptorOf())
    } catch (err) {
      thrown = err
    }
    expect(thrown).toMatchObject({ code: 'IAM_SERVER_OPTION_INVALID', meta: { option: key, reason: 'unknown-option' } })
    expect((thrown as { meta: { detail: string } }).meta.detail).toContain(`"${meant}"`)
  })

  // SECURITY: a key the guard reads as `undefined` is missing, however it is held, and its default applies.
  it.each([
    ['actoin', 'action', { action: undefined, actoin: 'approve', resource: 'invoice' }],
    ['actsOn', 'action', { action: undefined, actsOn: 'approve', resource: 'invoice' }],
    ['type', 'resource', { action: 'approve', resource: undefined, type: 'invoice' }],
    ['scopes', 'scope', { action: 'approve', resource: 'invoice', scope: undefined, scopes: 'org-1' }],
  ])('still refuses %s when %s is there but undefined', (key, meant, meta) => {
    let thrown: unknown
    try {
      IamAuthorize(meta as never)({}, 'approve', descriptorOf())
    } catch (err) {
      thrown = err
    }
    expect(thrown).toMatchObject({ code: 'IAM_SERVER_OPTION_INVALID', meta: { option: key, reason: 'unknown-option' } })
    expect((thrown as { meta: { detail: string } }).meta.detail).toContain(`"${meant}"`)
  })

  it('the guard still denies, through onError, a near miss set by hand beside an action that is undefined', async () => {
    const onError = vi.fn(() => false)
    const guard = iamNestAccessGuard(makeEngine(), { onError })
    // Read as no action, GET falls back to `read`, which the viewer holds.
    expect(await guard(makeCtx(handlerWith({ action: undefined, actsOn: 'approve', resource: 'post' })))).toBe(false)
    expect(onError).toHaveBeenCalledOnce()
  })

  it('control: a key of the app’s own is kept, at decoration and in the guard', async () => {
    const meta = { action: 'read', audit: true, mine: 1, notes: 'x', resource: 'post' }
    expect(() => IamAuthorize(meta as never)({}, 'read', descriptorOf())).not.toThrow()
    expect(await iamNestAccessGuard(makeEngine())(makeCtx(handlerWith(meta)))).toBe(true)
  })
})

// SECURITY: the default id reader refuses a path it cannot read one way, and an `onError` that answers `true` turned
// that refusal into a pass with no check at all, for any client that sent such a path.
describe('a request the guard refuses on its own reading is refused whatever onError answers', () => {
  function ctxWith(request: Record<string, unknown>) {
    return {
      getHandler: () => handlerWith({ action: 'read', resource: 'post' }),
      switchToHttp: () => ({
        getRequest: () => ({ headers: {}, method: 'GET', user: { id: 'u1' }, ...request }),
      }),
    }
  }

  it.each([
    ['an id with a dot segment', { params: { id: 'a/../b' }, path: '/posts/a/../b' }],
    ['an id a file system folds further than lower case', { params: { id: 'ſecret' }, path: '/posts/ſecret' }],
    ['an id beside a wildcard that matched something', { params: { '*': 'rest', id: '42' }, url: '/posts/42/rest' }],
  ])('%s', async (_label, request) => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    const onError = vi.fn((_err: Error, _request: unknown) => true)
    expect(await iamNestAccessGuard(engine, { onError })(ctxWith(request))).toBe(false)
    expect(onError).toHaveBeenCalledOnce()
    expect(can).not.toHaveBeenCalled()
  })

  it('control: the same id read by the app’s own getResourceId is checked, and onError still decides a failure', async () => {
    const engine = makeEngine()
    const guard = iamNestAccessGuard(engine, { getResourceId: () => '42', onError: () => true })
    expect(await guard(ctxWith({ params: { id: 'a/../b' } }))).toBe(true)
    vi.spyOn(engine, 'can').mockRejectedValue(new Error('the store is down'))
    expect(await guard(ctxWith({ params: { id: '42' } }))).toBe(true)
  })
})

// SECURITY: the guard read the requirement off the handler alone, `__accessMeta` first. One set with `@SetMetadata` on
// the controller class was ignored, so every method of it ran unchecked, and one set on the handler above
// `@IamAuthorize` was dropped without a word.
describe('a requirement set with IAM_ACCESS_METADATA_KEY where the guard does not read it is refused', () => {
  function ctxOf(controller: object, handler: object) {
    return { ...makeCtx(handler), getClass: () => controller }
  }

  it.each([
    ['an undecorated method', undefined],
    ['a decorated one', { action: 'read', resource: 'post' }],
  ])('on the controller class, %s is refused, whatever onError answers', async (_label, own) => {
    class Posts {
      show() {
        return null
      }
    }
    // What `@SetMetadata(IAM_ACCESS_METADATA_KEY, ...)` does on a class.
    Reflect.defineMetadata(IAM_ACCESS_METADATA_KEY, { action: 'delete', resource: 'post' }, Posts)
    if (own !== undefined) {
      const descriptor = Object.getOwnPropertyDescriptor(Posts.prototype, 'show') as PropertyDescriptor
      IamAuthorize(own)(Posts.prototype, 'show', descriptor)
    }
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    const onError = vi.fn((_err: Error, _request: unknown) => true)
    expect(await iamNestAccessGuard(engine, { onError })(ctxOf(Posts, Posts.prototype.show))).toBe(false)
    expect(onError).toHaveBeenCalledOnce()
    expect(String(onError.mock.calls[0]?.[0])).toContain('controller class')
    expect(can).not.toHaveBeenCalled()
  })

  it('on a base controller class, a method of a class that extends it is refused', async () => {
    class Base {}
    Reflect.defineMetadata(IAM_ACCESS_METADATA_KEY, { action: 'delete', resource: 'post' }, Base)
    class Posts extends Base {
      show() {
        return null
      }
    }
    expect(await iamNestAccessGuard(makeEngine())(ctxOf(Posts, Posts.prototype.show))).toBe(false)
  })

  it('on the handler above @IamAuthorize, the two requirements are refused, whatever onError answers', async () => {
    class Posts {
      remove() {
        return null
      }
    }
    const descriptor = Object.getOwnPropertyDescriptor(Posts.prototype, 'remove') as PropertyDescriptor
    IamAuthorize({ action: 'read', resource: 'post' })(Posts.prototype, 'remove', descriptor)
    // What `@SetMetadata(IAM_ACCESS_METADATA_KEY, ...)` listed above it does to the same function.
    Reflect.defineMetadata(IAM_ACCESS_METADATA_KEY, { action: 'delete', resource: 'post' }, descriptor.value)
    const onError = vi.fn((_err: Error, _request: unknown) => true)
    expect(await iamNestAccessGuard(makeEngine(), { onError })(ctxOf(Posts, descriptor.value))).toBe(false)
    expect(onError).toHaveBeenCalledOnce()
    expect(String(onError.mock.calls[0]?.[0])).toContain('two requirements')
  })

  it('control: the key set on a method alone, with no @IamAuthorize, is read as the requirement', async () => {
    class Posts {
      show() {
        return null
      }
    }
    Reflect.defineMetadata(IAM_ACCESS_METADATA_KEY, { action: 'read', resource: 'post' }, Posts.prototype.show)
    expect(await iamNestAccessGuard(makeEngine())(ctxOf(Posts, Posts.prototype.show))).toBe(true)
  })

  it('control: a class with no such key, and a decorated method, is checked on its merits', async () => {
    class Posts {
      show() {
        return null
      }
    }
    const descriptor = Object.getOwnPropertyDescriptor(Posts.prototype, 'show') as PropertyDescriptor
    IamAuthorize({ action: 'read', resource: 'post' })(Posts.prototype, 'show', descriptor)
    expect(await iamNestAccessGuard(makeEngine())(ctxOf(Posts, Posts.prototype.show))).toBe(true)
  })
})

// SECURITY: a decorator listed above `@IamAuthorize` that wraps the method in a new function, and copies none of its
// metadata, as a hand-written timing or retry decorator does, left a handler the guard read as undecorated, so the
// route ran unchecked.
describe('a handler a decorator above @IamAuthorize wrapped without its metadata is still checked', () => {
  /** A decorator that wraps the method and copies nothing. */
  const timed: MethodDecorator = (_target, _key, descriptor) => {
    const original = descriptor.value as unknown as (...args: unknown[]) => unknown
    const wrapper = function (this: unknown, ...args: unknown[]) {
      return original.apply(this, args)
    }
    return { ...descriptor, value: wrapper as never }
  }

  /** Applies method decorators as TypeScript does, the last listed first, and returns the method Nest calls. */
  function decorate(target: { prototype: object }, key: string, ...decorators: MethodDecorator[]): object {
    let descriptor = Object.getOwnPropertyDescriptor(target.prototype, key) as PropertyDescriptor
    for (const decorator of [...decorators].reverse()) {
      descriptor = (decorator(target.prototype, key, descriptor) as PropertyDescriptor | undefined) ?? descriptor
    }
    Object.defineProperty(target.prototype, key, descriptor)
    return descriptor.value
  }

  function ctxOf(controller: object, handler: object) {
    return { ...makeCtx(handler), getClass: () => controller }
  }

  it.each([
    ['read', true],
    ['delete', false],
  ])('a viewer asking to %s: %s', async (action, answer) => {
    class Posts {
      route() {
        return null
      }
    }
    const handler = decorate(Posts, 'route', timed, IamAuthorize({ action, resource: 'post' }))
    expect('__accessMeta' in handler).toBe(false)
    expect(await iamNestAccessGuard(makeEngine())(ctxOf(Posts, handler))).toBe(answer)
  })

  it('a method a class that extends the controller inherits is checked too', async () => {
    class Base {
      route() {
        return null
      }
    }
    const handler = decorate(Base, 'route', timed, IamAuthorize({ action: 'delete', resource: 'post' }))
    class Posts extends Base {}
    expect(await iamNestAccessGuard(makeEngine())(ctxOf(Posts, handler))).toBe(false)
  })

  it('control: an override with no decorator of its own is not checked by the base method’s requirement', async () => {
    class Base {
      route() {
        return null
      }
    }
    decorate(Base, 'route', timed, IamAuthorize({ action: 'delete', resource: 'post' }))
    class Posts extends Base {
      override route() {
        return null
      }
    }
    expect(await iamNestAccessGuard(makeEngine())(ctxOf(Posts, Posts.prototype.route))).toBe(true)
  })

  it('control: an undecorated method beside a wrapped one still passes', async () => {
    class Posts {
      route() {
        return null
      }
      open() {
        return null
      }
    }
    decorate(Posts, 'route', timed, IamAuthorize({ action: 'delete', resource: 'post' }))
    expect(await iamNestAccessGuard(makeEngine())(ctxOf(Posts, Posts.prototype.open))).toBe(true)
  })
})

// SECURITY: where the guard cannot tell for sure which one requirement applies, it denies.
describe('a recovered requirement the guard cannot tell from another is refused', () => {
  const timed: MethodDecorator = (_target, _key, descriptor) => {
    const original = descriptor.value as unknown as (...args: unknown[]) => unknown
    const wrapper = function (this: unknown, ...args: unknown[]) {
      return original.apply(this, args)
    }
    return { ...descriptor, value: wrapper as never }
  }

  /** A decorator that wraps the method and puts a requirement of its own on the wrapper, as `@SetMetadata` would. */
  const timedWith =
    (meta: object): MethodDecorator =>
    (target, key, descriptor) => {
      const wrapped = timed(target, key, descriptor) as PropertyDescriptor
      Reflect.defineMetadata(IAM_ACCESS_METADATA_KEY, meta, wrapped.value)
      return wrapped
    }

  /** A decorator that wraps the method and copies its Reflect metadata, as the common ones do. */
  const timedCopying: MethodDecorator = (target, key, descriptor) => {
    const wrapped = timed(target, key, descriptor) as PropertyDescriptor
    for (const k of Reflect.getMetadataKeys(descriptor.value as object)) {
      Reflect.defineMetadata(k, Reflect.getMetadata(k, descriptor.value as object), wrapped.value)
    }
    return wrapped
  }

  function decorate(target: { prototype: object }, key: string, ...decorators: MethodDecorator[]): object {
    let descriptor = Object.getOwnPropertyDescriptor(target.prototype, key) as PropertyDescriptor
    for (const decorator of [...decorators].reverse()) {
      descriptor = (decorator(target.prototype, key, descriptor) as PropertyDescriptor | undefined) ?? descriptor
    }
    Object.defineProperty(target.prototype, key, descriptor)
    return descriptor.value
  }

  function ctxOf(controller: object, handler: object) {
    return { ...makeCtx(handler), getClass: () => controller }
  }

  it('a second @IamAuthorize above a wrapper that copies nothing is refused when the class is defined', () => {
    class Posts {
      route() {
        return null
      }
    }
    expect(() =>
      decorate(
        Posts,
        'route',
        IamAuthorize({ action: 'delete', resource: 'post' }),
        timed,
        IamAuthorize({ action: 'read', resource: 'post' }),
      ),
    ).toThrow(
      expect.objectContaining({
        code: 'IAM_SERVER_OPTION_INVALID',
        meta: expect.objectContaining({ reason: 'decorated-twice' }),
      }),
    )
  })

  it('a handler two prototypes of the controller hold, each decorated, is refused', async () => {
    class Base {
      route() {
        return null
      }
    }
    class Posts extends Base {
      override route() {
        return null
      }
    }
    decorate(Base, 'route', IamAuthorize({ action: 'read', resource: 'post' }))
    decorate(Posts, 'route', IamAuthorize({ action: 'delete', resource: 'post' }))
    // Both stand at one function that carries none of either, as a decorator applied to both would leave it.
    const shared = function route() {
      return null
    }
    Object.defineProperty(Base.prototype, 'route', { configurable: true, value: shared, writable: true })
    Object.defineProperty(Posts.prototype, 'route', { configurable: true, value: shared, writable: true })
    const onError = vi.fn((_err: Error, _request: unknown) => true)
    expect(await iamNestAccessGuard(makeEngine(), { onError })(ctxOf(Posts, shared))).toBe(false)
    expect(onError).toHaveBeenCalledOnce()
  })

  it.each([
    ['null', null],
    ['a string', 'read'],
    ['an array', [{ action: 'read' }]],
    ['action as a number', { action: 1 }],
    ['infer as a string', { infer: 'true' }],
  ])('@IamAuthorize refuses %s as its metadata when the class is defined', (_label, meta) => {
    let thrown: unknown
    try {
      IamAuthorize(meta as never)({}, 'route', { configurable: true, value: () => null, writable: true })
    } catch (err) {
      thrown = err
    }
    expect(thrown).toMatchObject({
      code: 'IAM_SERVER_OPTION_INVALID',
      meta: { fn: 'IamAuthorize', framework: 'nest', option: 'meta', reason: 'not-readable' },
    })
  })

  it('a wrapper above @IamAuthorize that puts a requirement of its own on the handler is refused', async () => {
    class Posts {
      route() {
        return null
      }
    }
    const handler = decorate(
      Posts,
      'route',
      timedWith({ action: 'read', resource: 'post' }),
      IamAuthorize({ action: 'delete', resource: 'post' }),
    )
    const onError = vi.fn((_err: Error, _request: unknown) => true)
    expect(await iamNestAccessGuard(makeEngine(), { onError })(ctxOf(Posts, handler))).toBe(false)
    expect(String(onError.mock.calls[0]?.[0])).toContain('two requirements')
  })

  it.each([
    ['read', true],
    ['delete', false],
  ])('control: a wrapper that copies the metadata keeps the one requirement: %s is %s', async (action, answer) => {
    class Posts {
      route() {
        return null
      }
    }
    const handler = decorate(Posts, 'route', timedCopying, IamAuthorize({ action, resource: 'post' }))
    expect(await iamNestAccessGuard(makeEngine())(ctxOf(Posts, handler))).toBe(answer)
  })
})

// SECURITY: the guard read every context as HTTP. On a microservice message, `switchToHttp().getRequest()` is the
// message's own data, so the sender picked its subject; on a gateway it is the socket, and on a GraphQL field resolver
// the parent row, whose `user` field was taken for the caller.
describe('a decorated handler outside HTTP is refused', () => {
  function ctxOf(type: string, request: unknown) {
    return {
      getHandler: () => handlerWith({ action: 'read', resource: 'post' }),
      getType: () => type,
      switchToHttp: () => ({ getRequest: () => request }),
    }
  }

  it.each([
    ['rpc', { user: { id: 'u1' } }],
    ['ws', { user: { id: 'u1' } }],
    ['graphql', { user: { id: 'u1' } }],
    ['rpc', 'a message that is text'],
    ['rpc', null],
  ])('a %s context is refused, whatever onError answers, naming the type', async (type, request) => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    const onError = vi.fn((_err: Error, _request: unknown) => true)
    expect(await iamNestAccessGuard(engine, { onError })(ctxOf(type, request) as never)).toBe(false)
    expect(onError).toHaveBeenCalledOnce()
    expect(String(onError.mock.calls[0]?.[0])).toContain(type)
    expect(can).not.toHaveBeenCalled()
  })

  it('control: an http context is checked on its merits', async () => {
    const ctx = ctxOf('http', { headers: {}, method: 'GET', params: {}, path: '/posts', user: { id: 'u1' } })
    expect(await iamNestAccessGuard(makeEngine())(ctx as never)).toBe(true)
  })

  it('control: an undecorated handler outside HTTP passes, as every undecorated one does', async () => {
    const ctx = {
      getHandler: () => function bare() {},
      getType: () => 'rpc',
      switchToHttp: () => ({ getRequest: () => ({ user: { id: 'u1' } }) }),
    }
    expect(await iamNestAccessGuard(makeEngine())(ctx as never)).toBe(true)
  })
})
