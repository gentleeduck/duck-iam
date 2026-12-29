import { runInNewContext } from 'node:vm'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl, IamRequest } from '../../types'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

// SECURITY: the engine reads one plain copy of a request, made at the call. Each field is read once, every own key is
// kept, also one that is not enumerable, and nothing a hook writes, or the caller changes while the check runs,
// reaches the other.

afterEach(() => {
  vi.restoreAllMocks()
})

const MODES = ['production', 'development'] as const

/** `fields`, with `key` holding `value` as a field that is not enumerable, as `Object.defineProperty` makes one. */
function hidden<T extends object>(fields: T, key: string, value: unknown): T {
  Object.defineProperty(fields, key, { configurable: true, value, writable: true })
  return fields
}

const allowedOf = (result: boolean | AccessControl.IDecision) => (typeof result === 'boolean' ? result : result.allowed)

/** Everybody with `viewer` may read a post, and with `admin` do anything, unless `field` holds `value`. */
function build(
  mode: AccessControl.Mode,
  field: string,
  value: unknown,
  hooks: IamEngineTypes.IHooks<string, string, string> = {},
) {
  const leaf = { field, operator: 'eq', value } as AccessControl.ICondition
  const adapter = new IamMemoryAdapter<string, string, string, string>({
    assignments: { u1: ['viewer'] },
    policies: [
      {
        algorithm: 'deny-overrides',
        id: 'guard',
        name: 'Guard',
        rules: [
          { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'a', priority: 0, resources: ['*'] },
          { actions: ['*'], conditions: { all: [leaf] }, effect: 'deny', id: 'd', priority: 0, resources: ['*'] },
        ],
      },
    ],
    roles: [
      { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
      { id: 'admin', name: 'Admin', permissions: [{ action: '*', resource: '*' }] },
    ],
  })
  const errors: unknown[] = []
  const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({
    adapter,
    hooks: { onError: (err) => void errors.push(err), ...hooks },
    mode,
  })
  return { adapter, engine, errors }
}

const identity = (req: IamRequest.IAccessRequest) => req

describe.each(MODES)('%s: a key that is not enumerable', (mode) => {
  const subject = () => ({ attributes: {}, id: 'u1', roles: ['viewer'] })

  it('of the resource, read by a deny, denies in can() with `beforeEvaluate` wired', async () => {
    const { engine, errors } = build(mode, 'resource.attributes.status', 'locked', { beforeEvaluate: identity })
    const resource = { attributes: hidden({}, 'status', 'locked'), type: 'post' }
    expect(await engine.can('u1', 'read', resource)).toBe(false)
    expect(await engine.can('u1', 'read', { attributes: { status: 'open' }, type: 'post' })).toBe(true)
    expect(errors).toEqual([])
  })

  it('of the environment, read by a deny, denies in can() and authorize()', async () => {
    for (const hooks of [{}, { beforeEvaluate: identity }]) {
      const { engine, errors } = build(mode, 'environment.ip', '10.0.0.1', hooks)
      const resource = { attributes: {}, type: 'post' }
      expect(await engine.can('u1', 'read', resource, hidden({}, 'ip', '10.0.0.1'))).toBe(false)
      const request = { action: 'read', environment: hidden({}, 'ip', '10.0.0.1'), resource, subject: subject() }
      expect(allowedOf(await engine.authorize(request))).toBe(false)
      expect(await engine.can('u1', 'read', resource, { ip: '10.0.0.2' })).toBe(true)
      expect(errors).toEqual([])
    }
  })

  it('of the subject, read by a deny, denies in authorize() with `beforeEvaluate` wired', async () => {
    const { engine, errors } = build(mode, 'subject.attributes.team', 'red', { beforeEvaluate: identity })
    const resource = { attributes: {}, type: 'post' }
    const banned = { ...subject(), attributes: hidden({}, 'team', 'red') }
    expect(allowedOf(await engine.authorize({ action: 'read', resource, subject: banned }))).toBe(false)
    expect(allowedOf(await engine.authorize({ action: 'read', resource, subject: subject() }))).toBe(true)
    expect(errors).toEqual([])
  })

  it('of the request, its scope, read by a deny, denies in authorize()', async () => {
    for (const hooks of [{}, { beforeEvaluate: identity }]) {
      const { engine, errors } = build(mode, 'scope', 'org-1', hooks)
      const request = hidden(
        { action: 'read', resource: { attributes: {}, type: 'post' }, subject: subject() },
        'scope',
        'org-1',
      ) as IamRequest.IAccessRequest
      expect(allowedOf(await engine.authorize(request))).toBe(false)
      expect(allowedOf(await engine.authorize({ ...request, scope: 'org-2' }))).toBe(true)
      expect(errors).toEqual([])
    }
  })

  it('of a check, read by a deny, denies in permissions() with a hook wired', async () => {
    const { engine, errors } = build(mode, 'resource.attributes.status', 'locked')
    const checks = [
      { action: 'read', attributes: hidden({}, 'status', 'locked'), resource: 'post', resourceId: 'p1' },
      { action: 'read', attributes: { status: 'open' }, resource: 'post', resourceId: 'p2' },
    ]
    expect(await engine.permissions('u1', checks)).toEqual({ 'read:post:p1': false, 'read:post:p2': true })
    expect(errors).toEqual([])
  })
})

describe('development: a key that is not enumerable', () => {
  it('of the resource, read by a deny, is in the explanation', async () => {
    const { engine } = build('development', 'resource.attributes.status', 'locked')
    const resource = { attributes: hidden({}, 'status', 'locked'), type: 'post' }
    const explained = await engine.explain('u1', 'read', resource)
    expect(explained.decision.allowed).toBe(false)
  })

  it('of a role permission, decides as the stored condition does', async () => {
    // The `none` group is the field that is not enumerable. The copy the interpreter read did not have it, so it
    // allowed a locked post, and disagreed with the table.
    const conditions = hidden({}, 'none', [
      { field: 'resource.attributes.status', operator: 'eq', value: 'locked' },
    ]) as AccessControl.IConditionGroup
    const adapter = new IamMemoryAdapter<string, string, string, string>({
      assignments: { u1: ['viewer'] },
      roles: [{ id: 'viewer', name: 'Viewer', permissions: [] }],
    })
    vi.spyOn(adapter, 'listRoles').mockResolvedValue([
      { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', conditions, resource: 'post' }] },
    ])
    const errors: unknown[] = []
    const engine = new IamEngine<string, string, string, string, 'development'>({
      adapter,
      hooks: { onError: (err) => void errors.push(err) },
      mode: 'development',
    })
    const locked = await engine.check('u1', 'read', { attributes: { status: 'locked' }, type: 'post' })
    const open = await engine.check('u1', 'read', { attributes: { status: 'open' }, type: 'post' })
    expect([locked.allowed, open.allowed]).toEqual([false, true])
    expect(locked.failure).toBeUndefined()
    expect(errors).toEqual([])
  })
})

describe.each(MODES)('%s: a list that holds more than its items', (mode) => {
  class Tags extends Array<string> {
    get owner(): string {
      return 'u2'
    }
  }
  const lists: [what: string, make: (owner: string) => unknown][] = [
    ['a field of its own', (owner) => Object.assign(['news'], { owner })],
    ['a field of its own that is not enumerable', (owner) => hidden(['news'], 'owner', owner)],
    ['a field of its own, and holes', (owner) => Object.assign([, , 'news'], { owner })],
    ['a getter of its class', (owner) => (owner === 'u2' ? Tags.from(['news']) : Object.assign(['news'], { owner }))],
  ]
  const HOOKS: [what: string, hooks: IamEngineTypes.IHooks<string, string, string>][] = [
    ['no hook', {}],
    ['`beforeEvaluate`', { beforeEvaluate: identity }],
    ['`afterEvaluate`', { afterEvaluate: () => undefined }],
  ]

  it.each(lists)('read by a deny, denies on every path: %s', async (_what, make) => {
    for (const [what, hooks] of HOOKS) {
      for (const [owner, allowed] of [
        ['u2', false],
        ['u3', true],
      ] as const) {
        const { engine, errors } = build(mode, 'resource.attributes.tags.owner', 'u2', hooks)
        const resource = () => ({ attributes: { tags: make(owner) }, type: 'post' }) as IamRequest.IResource
        const subject = { attributes: {}, id: 'u1', roles: ['viewer'] }
        const answers = [
          await engine.can('u1', 'read', resource()),
          allowedOf(await engine.authorize({ action: 'read', resource: resource(), subject })),
          Object.values(
            await engine.permissions('u1', [{ action: 'read', attributes: resource().attributes, resource: 'post' }]),
          )[0],
        ]
        expect([what, owner, answers]).toEqual([what, owner, [allowed, allowed, allowed]])
        expect(errors).toEqual([])
      }
    }
  })

  it('with a length of 2 ** 32 - 1 and one item, is copied by the item', async () => {
    const { engine, errors } = build(mode, 'resource.attributes.tags.owner', 'u2', { beforeEvaluate: identity })
    const tags: string[] = []
    tags[2 ** 32 - 2] = 'news'
    const resource = {
      attributes: { tags: Object.assign(tags, { owner: 'u2' }) },
      type: 'post',
    } as IamRequest.IResource
    const started = Date.now()
    expect(await engine.can('u1', 'read', resource)).toBe(false)
    expect(Date.now() - started).toBeLessThan(1000)
    expect(errors).toEqual([])
  })
})

describe.each(MODES)('%s: a list of a class, or from another realm', (mode) => {
  class Roles extends Array<string> {
    get banned(): boolean {
      return this.includes('banned')
    }
  }
  const LISTS: [what: string, make: (items: string[]) => string[]][] = [
    ['a list of a class', (items) => Roles.from(items)],
    ['a list from another realm', (items) => runInNewContext(JSON.stringify(items)) as string[]],
  ]
  const push = (list: unknown, item: string) => void (list as string[]).push(item)
  const WRITERS: [what: string, wire: (write: (req: IamRequest.IAccessRequest) => void) => object][] = [
    [
      '`beforeEvaluate`',
      (write) => ({
        beforeEvaluate: (req: IamRequest.IAccessRequest) => {
          write(req)
          return req
        },
      }),
    ],
    ['`afterEvaluate`', (write) => ({ afterEvaluate: write })],
  ]

  it.each(LISTS)('%s that a hook pushes to is new, in the subject the engine holds', async (_what, make) => {
    for (const [what, wire] of WRITERS) {
      const { adapter } = build(mode, 'subject.attributes.groups', 'none')
      vi.spyOn(adapter, 'getSubjectAttributes').mockImplementation(async () => ({ groups: make(['staff']) }))
      vi.spyOn(adapter, 'getSubjectRoles').mockImplementation(async () => make(['viewer']))
      const hooks: IamEngineTypes.IHooks<string, string, string> = wire((req) => {
        push(req.subject.attributes.groups, 'admins')
        push(req.subject.roles, 'admin')
      })
      const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({ adapter, hooks, mode })
      const resource = { attributes: {}, type: 'post' }
      await engine.can('u1', 'delete', resource)
      delete hooks.beforeEvaluate
      const seen: unknown[] = []
      hooks.afterEvaluate = (req) => void seen.push([...(req.subject.attributes.groups as string[])])
      expect([what, await engine.can('u1', 'delete', resource)]).toEqual([what, false])
      expect([what, seen]).toEqual([what, [['staff']]])
      expect([what, await engine.getEffectiveRoles('u1')]).toEqual([what, ['viewer']])
    }
  })

  it.each(LISTS)('%s that a hook pushes to is new, in the subject the caller built', async (_what, make) => {
    for (const [what, wire] of WRITERS) {
      const { adapter } = build(mode, 'subject.attributes.groups', 'none')
      const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({
        adapter,
        hooks: wire((req) => {
          push(req.subject.attributes.groups, 'admins')
          push(req.subject.roles, 'admin')
        }),
        mode,
      })
      const subject = { attributes: { groups: make(['staff']) }, id: 'u1', roles: make(['viewer']) }
      await engine.authorize({ action: 'delete', resource: { attributes: {}, type: 'post' }, subject })
      expect([what, [...subject.roles], [...subject.attributes.groups]]).toEqual([what, ['viewer'], ['staff']])
    }
  })

  it('of a class, has a deny on its getter apply on every path', async () => {
    for (const hooks of [{}, { beforeEvaluate: identity }, { afterEvaluate: () => undefined }]) {
      const { adapter, engine, errors } = build(mode, 'subject.attributes.groups.banned', true, hooks)
      vi.spyOn(adapter, 'getSubjectAttributes').mockImplementation(async () => ({ groups: Roles.from(['banned']) }))
      const resource = { attributes: {}, type: 'post' }
      const subject = { attributes: { groups: Roles.from(['banned']) }, id: 'u1', roles: ['viewer'] }
      expect(await engine.can('u1', 'read', resource)).toBe(false)
      expect(allowedOf(await engine.authorize({ action: 'read', resource, subject }))).toBe(false)
      expect(await engine.permissions('u1', [{ action: 'read', resource: 'post' }])).toEqual({ 'read:post': false })
      const free = { ...subject, attributes: { groups: Roles.from(['staff']) } }
      expect(allowedOf(await engine.authorize({ action: 'read', resource, subject: free }))).toBe(true)
      expect(errors).toEqual([])
    }
  })

  it('of a class with a field that is a value, is refused', async () => {
    class Tagged extends Array<string> {}
    ;(Tagged.prototype as unknown as { owner: string }).owner = 'u2'
    const { engine, errors } = build(mode, 'resource.attributes.tags.owner', 'u3')
    const resource = { attributes: { tags: Tagged.from(['news']) }, type: 'post' } as IamRequest.IResource
    expect(await engine.can('u1', 'read', resource)).toBe(false)
    expect(errors).toMatchObject([{ code: 'IAM_VALIDATION_FAILED' }])
  })
})

describe.each(MODES)('%s: a hook that writes to the request', (mode) => {
  const redact = (req: IamRequest.IAccessRequest) => {
    const subject = req.subject as unknown as { attributes: Record<string, unknown>; roles: string[] }
    delete subject.attributes.email
    subject.roles.push('admin')
    delete (req.resource.attributes as Record<string, unknown>).secret
    delete (req.environment as Record<string, unknown> | undefined)?.ip
  }
  const given = () => ({
    action: 'delete',
    environment: { ip: '10.0.0.1' },
    resource: { attributes: { secret: 's' }, type: 'post' },
    subject: { attributes: { email: 'a@b.c' }, id: 'u1', roles: ['viewer'] },
  })

  it.each([
    ['afterEvaluate', (hook: (req: IamRequest.IAccessRequest) => void) => ({ afterEvaluate: hook })],
    ['onDeny', (hook: (req: IamRequest.IAccessRequest) => void) => ({ onDeny: hook })],
  ] as const)('in %s changes nothing the caller holds', async (_name, wire) => {
    const { engine } = build(mode, 'action', 'none', wire(redact))
    const request = given()
    expect(allowedOf(await engine.authorize(request))).toBe(false)
    expect(allowedOf(await engine.authorize(request))).toBe(false)
    expect(request).toEqual(given())

    const resource = given().resource
    const environment = given().environment
    expect(await engine.can('u1', 'delete', resource, environment)).toBe(false)
    expect(allowedOf(await engine.check('u1', 'delete', resource, environment))).toBe(false)
    expect({ environment, resource }).toEqual({ environment: given().environment, resource: given().resource })
    // Nor the subject the engine holds for the next check.
    expect(await engine.can('u1', 'delete', resource, environment)).toBe(false)
  })
})

/** The engines a test of a request the caller changes runs on: with no hook, and with one that is handed the request. */
const WIRINGS = [
  ['no hook', false],
  ['`onError` wired', true],
] as const

/** An engine of {@link build}, with `onError` wired when `hooked`, else with no hook at all. */
function wired(mode: AccessControl.Mode, hooked: boolean, field: string, value: unknown) {
  const built = build(mode, field, value)
  if (hooked) return built.engine
  return new IamEngine<string, string, string, string, AccessControl.Mode>({ adapter: built.adapter, mode })
}

/** `fields` in an object without a prototype, as `node:sqlite` rows and `Object.create(null)` make one. */
function bare<T extends object>(fields: T): T {
  return Object.assign(Object.create(null), fields)
}

// SECURITY: what decides the check is read at the call, one level deep, also with no hook wired: the subject's id, its
// role list, its grants and its attributes, the resource's type, id and attributes, and the environment. An app that
// reuses one request object, as a session's cached subject, and changes it for the next check while one runs, changed
// the one under way. A value nested deeper is read when the conditions run.
describe.each(MODES)('%s: a request the caller changes while the check runs', (mode) => {
  describe.each(WIRINGS)('with %s', (_wiring, hooked) => {
    it('is checked as it was at the call: authorize()', async () => {
      const engine = wired(mode, hooked, 'action', 'none')
      const subject = { attributes: {}, id: 'u1', roles: ['viewer'] }
      const pending = engine.authorize({ action: 'delete', resource: { attributes: {}, type: 'post' }, subject })
      subject.roles.push('admin')
      expect(allowedOf(await pending)).toBe(false)
    })

    it('is checked as it was at the call: can() and check()', async () => {
      const engine = wired(mode, hooked, 'resource.attributes.status', 'locked')
      for (const call of [
        (resource: IamRequest.IResource) => engine.can('u1', 'read', resource),
        async (resource: IamRequest.IResource) => allowedOf(await engine.check('u1', 'read', resource)),
      ]) {
        const resource = { attributes: { status: 'locked' } as Record<string, string>, type: 'post' }
        const pending = call(resource)
        resource.attributes.status = 'open'
        expect(await pending).toBe(false)
      }
    })

    it('is checked as it was at the call: permissions()', async () => {
      const engine = wired(mode, hooked, 'environment.ip', '10.0.0.1')
      const environment = { ip: '10.0.0.1' }
      const attributes = { status: 'open' }
      const pending = engine.permissions('u1', [{ action: 'read', attributes, resource: 'post' }], environment)
      environment.ip = '10.0.0.2'
      attributes.status = 'locked'
      expect(await pending).toEqual({ 'read:post': false })
    })

    it('is checked as it was at the call: a subject and a resource without a prototype', async () => {
      const engine = wired(mode, hooked, 'resource.attributes.status', 'locked')
      const subject = bare({ attributes: bare({}), id: 'u1', roles: ['viewer'] })
      const resource = bare({ attributes: bare({ status: 'locked' }), type: 'post' })
      const pending = engine.authorize({ action: 'read', resource, subject })
      subject.roles.push('admin')
      ;(resource.attributes as Record<string, unknown>).status = 'open'
      expect(allowedOf(await pending)).toBe(false)
      const deleting = engine.authorize({ action: 'delete', resource: bare({ attributes: {}, type: 'post' }), subject })
      ;(subject.roles as string[]).length = 1
      expect(allowedOf(await deleting)).toBe(true)
    })

    it('is checked as it was at the call: a resource without a prototype in can()', async () => {
      const engine = wired(mode, hooked, 'resource.attributes.status', 'locked')
      const resource = bare({ attributes: bare({ status: 'locked' }), type: 'post' })
      const pending = engine.can('u1', 'read', resource)
      ;(resource.attributes as Record<string, unknown>).status = 'open'
      expect(await pending).toBe(false)
    })

    it.each([
      ['without', {}],
      ['with', { now: 5 }],
    ] as const)('is checked as it was at the call: an environment %s a clock', async (_clock, clock) => {
      const engine = wired(mode, hooked, 'environment.ip', '10.0.0.1')
      const environment = { ip: '10.0.0.1', ...clock }
      const resource = { attributes: {}, type: 'post' }
      const subject = { attributes: {}, id: 'u1', roles: ['viewer'] }
      const pending = [
        engine.can('u1', 'read', resource, environment),
        engine.check('u1', 'read', resource, environment).then(allowedOf),
        engine.authorize({ action: 'read', environment, resource, subject }).then(allowedOf),
        engine
          .permissions('u1', [{ action: 'read', resource: 'post' }], environment)
          .then((map) => (map as Record<string, boolean>)['read:post']),
      ]
      environment.ip = '10.0.0.2'
      expect(await Promise.all(pending)).toEqual([false, false, false, false])
      // The engine set its clock on its own copy.
      expect(environment).toEqual({ ip: '10.0.0.2', ...clock })
    })

    it('is checked as it was at the call: a grant the caller changes', async () => {
      const engine = wired(mode, hooked, 'action', 'none')
      const grant = { role: 'viewer', scope: 'org-1' }
      const scopedRoles = [grant]
      const subject = { attributes: {}, id: 'u1', roles: [] as string[], scopedRoles }
      const resource = { attributes: {}, type: 'post' }
      const changed = engine.authorize({ action: 'delete', resource, scope: 'org-1', subject })
      grant.role = 'admin'
      const added = engine.authorize({ action: 'delete', resource, scope: 'org-2', subject })
      scopedRoles.push({ role: 'admin', scope: 'org-2' })
      expect([allowedOf(await changed), allowedOf(await added)]).toEqual([false, false])
    })

    it('is checked as it was at the call: a subject and a resource of a class', async () => {
      const engine = wired(mode, hooked, 'resource.attributes.status', 'locked')
      class Subject {
        attributes = {}
        id = 'u1'
        held = ['viewer']
        get roles(): string[] {
          return this.held
        }
      }
      class Post {
        type = 'post'
        bag: Record<string, unknown> = { status: 'locked' }
        get attributes(): Record<string, unknown> {
          return this.bag
        }
      }
      const subject = new Subject()
      const resource = new Post()
      const pending = engine.authorize({ action: 'read', resource, subject } as IamRequest.IAccessRequest)
      resource.bag = { status: 'open' }
      expect(allowedOf(await pending)).toBe(false)
      const deleting = engine.authorize({
        action: 'delete',
        resource: { attributes: {}, type: 'post' },
        subject,
      } as IamRequest.IAccessRequest)
      subject.held = ['admin']
      expect(allowedOf(await deleting)).toBe(false)
    })
  })
})

describe.each(MODES)('%s: a field of the request that is a getter', (mode) => {
  it.each([
    ['set', { now: 5 }],
    ['not set', {}],
  ] as const)('is read once in authorize(), with the clock %s', async (_clock, clock) => {
    const reads: Record<string, number> = {}
    const field = <T>(name: string, value: T) => ({
      enumerable: true,
      get() {
        reads[name] = (reads[name] ?? 0) + 1
        return value
      },
    })
    const request = Object.defineProperties({} as IamRequest.IAccessRequest, {
      action: field('action', 'read'),
      environment: field('environment', { ...clock }),
      resource: field('resource', { attributes: {}, type: 'post' }),
      scope: field('scope', 'org-1'),
      subject: { enumerable: true, value: { attributes: {}, id: 'u1', roles: ['viewer'] } },
    })
    const { engine, errors } = build(mode, 'scope', 'org-2')
    expect(allowedOf(await engine.authorize(request))).toBe(true)
    expect(reads).toEqual({ action: 1, environment: 1, resource: 1, scope: 1 })
    expect(errors).toEqual([])
  })
})

describe.each(MODES)('%s: permissions()', (mode) => {
  it('reads the hooks once for the batch: one wired while it runs is not handed the cached subject', async () => {
    const { adapter } = build(mode, 'action', 'none')
    // The engine holds this very object, so what is wired on it later is read.
    const hooks: IamEngineTypes.IHooks<string, string, string> = {}
    const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({ adapter, hooks, mode })
    hooks.afterEvaluate = () => {
      hooks.beforeEvaluate = (req) => {
        ;(req.subject.roles as string[]).push('admin')
        return req
      }
    }
    await engine.permissions('u1', [
      { action: 'read', resource: 'post' },
      { action: 'update', resource: 'post' },
    ])
    delete hooks.beforeEvaluate
    delete hooks.afterEvaluate
    expect(await engine.can('u1', 'delete', { attributes: {}, type: 'post' })).toBe(false)
  })

  it('hands no hook the caller own environment or attributes when the subject cannot be loaded', async () => {
    const redact = (req: IamRequest.IAccessRequest) => {
      delete (req.environment as Record<string, unknown> | undefined)?.ip
      delete (req.resource.attributes as Record<string, unknown>).secret
    }
    const { adapter, engine } = build(mode, 'action', 'none', {
      afterEvaluate: redact,
      onDeny: redact,
      onError: (_err, req) => redact(req),
    })
    vi.spyOn(adapter, 'getSubjectRoles').mockRejectedValue(new Error('store down'))
    const environment = { ip: '10.0.0.1' }
    const checks = [
      { action: 'read', attributes: { secret: 's' }, resource: 'post' },
      { action: 'update', attributes: { secret: 's' }, resource: 'post' },
    ]
    expect(await engine.permissions('u1', checks, environment)).toEqual({ 'read:post': false, 'update:post': false })
    expect(environment).toEqual({ ip: '10.0.0.1' })
    expect(checks.map((c) => c.attributes)).toEqual([{ secret: 's' }, { secret: 's' }])
  })

  it('reads the environment once, and one clock, for the batch', async () => {
    let reads = 0
    const environment = Object.defineProperty({}, 'ip', {
      enumerable: true,
      get() {
        reads++
        return '10.0.0.2'
      },
    }) as IamRequest.IEnvironment
    const clocks: unknown[] = []
    const { engine } = build(mode, 'environment.ip', '10.0.0.1', {
      afterEvaluate: (req) => void clocks.push(req.environment?.now),
    })
    let now = 1_800_000_000_000
    vi.spyOn(Date, 'now').mockImplementation(() => now++)
    const checks = ['read', 'update', 'delete'].map((action) => ({ action, resource: 'post' }))
    expect(await engine.permissions('u1', checks, environment)).toEqual({
      'delete:post': false,
      'read:post': true,
      'update:post': false,
    })
    expect(reads).toBe(1)
    expect(new Set(clocks).size).toBe(1)
  })
})

/** `fields`, with a `then` that is a getter, counting its reads in `reads.count`, as an extractor answer may hold one. */
function withThenGetter<T extends object>(fields: T, reads: { count: number }): T {
  return Object.defineProperty(fields, 'then', {
    configurable: true,
    get() {
      reads.count++
      return undefined
    },
  })
}

describe.each(MODES)('%s: a value of the request whose then is a getter', (mode) => {
  const HOOKS: [what: string, hooks: IamEngineTypes.IHooks<string, string, string> | undefined][] = [
    ['no hook', undefined],
    ['`afterEvaluate`', { afterEvaluate: () => undefined }],
    ['`beforeEvaluate`', { beforeEvaluate: identity }],
  ]

  // A gate reads `then` once to tell a promise from a value. Read once more by the engine, a getter there could answer
  // otherwise, which is the double read the copy is there to keep out.
  it.each(HOOKS)('is not read by the engine, with %s', async (what, hooks) => {
    const reads = { count: 0 }
    const { adapter } = build(mode, 'action', 'none')
    const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({ adapter, hooks, mode })
    const resource = () => withThenGetter({ attributes: {}, id: 'p1', type: 'post' }, reads)
    const environment = () => withThenGetter({ ip: '10.0.0.1' }, reads)
    const subject = { attributes: {}, id: 'u1', roles: ['viewer'] }
    const answers = [
      await engine.can('u1', 'read', resource(), environment()),
      allowedOf(await engine.check('u1', 'read', resource(), environment())),
      allowedOf(await engine.authorize({ action: 'read', environment: environment(), resource: resource(), subject })),
      Object.values(await engine.permissions('u1', [{ action: 'read', resource: 'post' }], environment()))[0],
    ]
    expect([what, answers, reads.count]).toEqual([what, [true, true, true, true], 0])
  })

  it('in the copy a hook is handed, denies a condition that reads it', async () => {
    const reads = { count: 0 }
    const refused: unknown[] = []
    const { engine } = build(mode, 'resource.then', 'x', {
      afterEvaluate: () => undefined,
      onPolicyError: (err) => void refused.push(err),
    })
    expect(await engine.can('u1', 'read', withThenGetter({ attributes: {}, type: 'post' }, reads))).toBe(false)
    expect(reads.count).toBe(0)
    expect(refused).toMatchObject([{ code: 'IAM_VALIDATION_FAILED' }])
    // Control: the deny reads nothing where the resource holds no `then`.
    expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(true)
  })
})

// SECURITY: with no hook wired the check reads the caller's objects, as 6.0.0 read them, but the fields that say who
// asks for what are read once, at the call. An app that fills in one subject or one resource for each request, and
// checks two at once, had the first checked with the second's roles or attributes.
describe.each(MODES)('%s: with no hook, a field the caller sets again while the check runs', (mode) => {
  const engineOf = () => {
    const { adapter } = build(mode, 'resource.attributes.locked', true)
    vi.spyOn(adapter, 'getSubjectRoles').mockImplementation(async (id) => (id === 'admin-1' ? ['admin'] : ['viewer']))
    return new IamEngine<string, string, string, string, AccessControl.Mode>({ adapter, mode })
  }

  it('is read as it was at the call: the subject of authorize()', async () => {
    const engine = engineOf()
    const subject = { attributes: {}, id: '', roles: [] as string[] }
    const check = (id: string, roles: string[]) => {
      subject.id = id
      subject.roles = roles
      return engine.authorize({ action: 'delete', resource: { attributes: {}, type: 'post' }, subject })
    }
    const [viewer, admin] = await Promise.all([check('viewer-1', ['viewer']), check('admin-1', ['admin'])])
    expect([allowedOf(viewer), allowedOf(admin)]).toEqual([false, true])
  })

  it.each([
    [
      'can()',
      (engine: ReturnType<typeof engineOf>, resource: IamRequest.IResource) =>
        engine.can('admin-1', 'delete', resource),
    ],
    [
      'authorize()',
      async (engine: ReturnType<typeof engineOf>, resource: IamRequest.IResource) =>
        allowedOf(
          await engine.authorize({
            action: 'delete',
            resource,
            subject: { attributes: {}, id: 'admin-1', roles: ['admin'] },
          }),
        ),
    ],
  ] as const)('is read as it was at the call: the resource of %s', async (_name, call) => {
    const engine = engineOf()
    const resource: { attributes: Record<string, boolean>; id: string; type: string } = {
      attributes: {},
      id: '',
      type: 'post',
    }
    const answers = await Promise.all(
      (
        [
          ['p1', true],
          ['p2', false],
        ] as const
      ).map(([id, locked]) => {
        resource.id = id
        resource.attributes = { locked }
        return call(engine, resource)
      }),
    )
    expect(answers).toEqual([false, true])
  })
})

describe.each(MODES)('%s: a hook wired while the check runs', (mode) => {
  it('is handed a copy, though the check copied nothing at the call', async () => {
    const { adapter } = build(mode, 'action', 'none')
    const hooks: IamEngineTypes.IHooks<string, string, string> = {}
    const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({ adapter, hooks, mode })
    const roles = adapter.getSubjectRoles.bind(adapter)
    vi.spyOn(adapter, 'getSubjectRoles').mockImplementation(async (id, opts) => {
      hooks.afterEvaluate = (req) => {
        ;(req.subject.roles as string[]).push('admin')
        delete (req.resource.attributes as Record<string, unknown>).secret
        delete (req.environment as Record<string, unknown> | undefined)?.ip
      }
      return roles(id, opts)
    })
    const resource = { attributes: { secret: 's' }, type: 'post' }
    const environment = { ip: '10.0.0.1' }
    expect(await engine.can('u1', 'read', resource, environment)).toBe(true)
    expect({ environment, resource }).toEqual({
      environment: { ip: '10.0.0.1' },
      resource: { attributes: { secret: 's' }, type: 'post' },
    })
    delete hooks.afterEvaluate
    expect(await engine.can('u1', 'delete', { attributes: {}, type: 'post' })).toBe(false)
  })
})

describe.each(MODES)('%s: what a hook writes to the request of a permissions() check', (mode) => {
  it('reaches no other check of the batch', async () => {
    const { engine } = build(mode, 'environment.ip', '10.0.0.1', {
      onDeny: (req) => void delete (req.environment as Record<string, unknown> | undefined)?.ip,
    })
    const checks = ['read', 'update', 'delete'].map((action) => ({ action, resource: 'post' }))
    expect(await engine.permissions('u1', checks, { ip: '10.0.0.1' })).toEqual({
      'delete:post': false,
      'read:post': false,
      'update:post': false,
    })
  })

  it('reaches neither the scoped grants the engine holds nor the next check', async () => {
    const { adapter } = build(mode, 'action', 'none')
    await adapter.assignRole('u1', 'viewer', 'org-1')
    const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({
      adapter,
      hooks: {
        afterEvaluate: (req) => {
          const grants = req.subject.scopedRoles as { role: string; scope: string }[]
          for (const grant of grants) grant.role = 'admin'
          grants.push({ role: 'admin', scope: 'org-1' })
        },
      },
      mode,
    })
    const read = [{ action: 'read', resource: 'post', scope: 'org-1' }]
    expect(await engine.permissions('u1', read)).toEqual({ '@org-1:read:post': true })
    expect(await engine.can('u1', 'delete', { attributes: {}, type: 'post' }, undefined, 'org-1')).toBe(false)
    expect(await engine.getEffectiveRoles('u1', 'org-1')).toEqual(['viewer'])
  })
})
