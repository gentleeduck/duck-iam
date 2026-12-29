import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { iamEvaluate } from '../../evaluate'
import type { AccessControl, IamPrimitives, IamRequest } from '../../types'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

// SECURITY: the fields of an ORM's row are often getters of its class. A condition that took such a field for missing
// skipped every deny that names it. The engine also copies parts of a request, and a copy has no getters.

/** The same fields, as getters of a class. They only work on the object itself: a copy lacks what is private. */
function asRow<T extends object>(fields: T): T {
  class Row {
    readonly #fields = fields
    static read(row: Row, name: string): unknown {
      return Reflect.get(row.#fields, name)
    }
    // A relation that was not loaded. No policy asks for it.
    get comments(): never {
      throw new Error('not loaded')
    }
  }
  for (const name of Object.keys(fields)) {
    Object.defineProperty(Row.prototype, name, {
      get(this: Row) {
        return Row.read(this, name)
      },
    })
  }
  return new Row() as unknown as T
}

// A policy can ask for more than the types name.
const SUBJECT = {
  attributes: { team: 'red' },
  id: 'u1',
  plan: 'free',
  roles: ['staff'],
  scopedRoles: [{ role: 'helper', scope: 'org-1' }],
}

const REQUEST = {
  action: 'read',
  environment: { ip: '10.0.0.1' },
  resource: { attributes: { status: 'locked' }, id: 'post-1', type: 'post' },
  scope: 'org-1',
  subject: SUBJECT,
} satisfies IamRequest.IAccessRequest

const FORMS: [what: string, request: IamRequest.IAccessRequest][] = [
  ['nothing', REQUEST],
  ['the request', asRow(REQUEST)],
  ['`subject`', { ...REQUEST, subject: asRow(REQUEST.subject) }],
  ['`subject.attributes`', { ...REQUEST, subject: { ...REQUEST.subject, attributes: asRow({ team: 'red' }) } }],
  ['`resource`', { ...REQUEST, resource: asRow(REQUEST.resource) }],
  ['`resource.attributes`', { ...REQUEST, resource: { ...REQUEST.resource, attributes: asRow({ status: 'locked' }) } }],
  ['`environment`', { ...REQUEST, environment: asRow(REQUEST.environment) }],
]

const FIELDS: [field: string, value: string][] = [
  ['environment.ip', '10.0.0.1'],
  ['resource.attributes.status', 'locked'],
  ['resource.id', 'post-1'],
  ['resource.type', 'post'],
  ['scope', 'org-1'],
  ['subject.attributes.team', 'red'],
  ['subject.id', 'u1'],
  ['subject.plan', 'free'],
  ['subject.roles', 'helper'],
]

const ENGINES: [mode: string, config: object][] = [
  ['production', { mode: 'production' }],
  ['development', { mode: 'development' }],
  ['first-applicable', { mode: 'development', policyCombine: 'first-applicable' }],
]

/** Everybody may do everything, unless `field` holds `value`. */
function build(config: object, field: string, value: string | number, hooks: IamEngineTypes.IHooks = {}) {
  const rule = (id: string, effect: AccessControl.Effect, conditions: AccessControl.IConditionGroup) =>
    ({ actions: ['*'], conditions, effect, id, priority: 0, resources: ['*'] }) as const
  const operator = field === 'subject.roles' ? 'contains' : 'eq'
  const adapter = new IamMemoryAdapter<string, string, string, string>({
    policies: [
      {
        algorithm: 'deny-overrides',
        id: 'guard',
        name: 'Guard',
        rules: [rule('a', 'allow', { all: [] }), rule('d', 'deny', { all: [{ field, operator, value }] })],
      },
    ],
    // `another` is stored too, so a condition naming it is not reported as naming a role nothing defines.
    roles: ['staff', 'helper', 'another'].map((id) => ({ id, name: id, permissions: [] })),
  })
  const errors: unknown[] = []
  const engine = new IamEngine<string, string, string, string, 'development'>({
    adapter,
    hooks: { ...hooks, onError: (err) => void errors.push(err), onPolicyError: (err) => void errors.push(err) },
    ...config,
  })
  return { adapter, engine, errors }
}
// In production the same calls answer with a boolean.
const allowedOf = (result: boolean | AccessControl.IDecision) => (typeof result === 'boolean' ? result : result.allowed)

describe.each(ENGINES)('%s: a request that is made of classes', (_mode, config) => {
  it.each(FORMS)('%s: every deny applies, as it does to plain objects', async (_what, request) => {
    for (const [field, value] of FIELDS) {
      const denying = build(config, field, value)
      expect([field, allowedOf(await denying.engine.authorize(request))]).toEqual([field, false])
      const other = build(config, field, 'another')
      expect([field, allowedOf(await other.engine.authorize(request))]).toEqual([field, true])
      expect([...denying.errors, ...other.errors]).toEqual([])
    }
  })

  it('as `beforeEvaluate` returns it', async () => {
    const beforeEvaluate = (req: IamRequest.IAccessRequest) =>
      asRow({ ...req, environment: asRow({ ...req.environment }), subject: asRow({ ...req.subject }) })
    for (const [field, value] of FIELDS) {
      const denying = build(config, field, value, { beforeEvaluate })
      expect([field, allowedOf(await denying.engine.authorize(REQUEST))]).toEqual([field, false])
      const other = build(config, field, 'another', { beforeEvaluate })
      expect([field, allowedOf(await other.engine.authorize(REQUEST))]).toEqual([field, true])
      expect([...denying.errors, ...other.errors]).toEqual([])
    }
  })

  it('a subject without `roles` has the scoped ones, and the other fields as before', async () => {
    for (const roles of [null, undefined]) {
      const request = { ...REQUEST, subject: asRow({ ...SUBJECT, roles }) } as unknown as IamRequest.IAccessRequest
      for (const [field, value] of FIELDS) {
        const { engine, errors } = build(config, field, value)
        expect([field, allowedOf(await engine.authorize(request))]).toEqual([field, false])
        expect(errors).toEqual([])
      }
    }
  })

  // SECURITY: a subject or a resource of a class is read through, but for the fields that decide the check, which are
  // read once at the call. Read through, a subject whose roles the caller set again while the check ran was checked
  // with those.
  it('a hook is given the objects of the request read through, with what decides the check read once', async () => {
    const seen: IamRequest.IAccessRequest[] = []
    const { engine } = build(config, 'subject.id', 'u1', { onDeny: (req) => void seen.push(req) })
    const resource = asRow(REQUEST.resource)
    const subject = asRow({ ...SUBJECT, scopedRoles: undefined })
    const environment = asRow({ ...REQUEST.environment, now: 5 })
    const request = { ...REQUEST, environment, resource, subject } as unknown as IamRequest.IAccessRequest
    await engine.authorize(request)
    expect(seen).toHaveLength(1)
    expect(seen[0]?.environment).toBe(environment)
    const handed = seen[0] as IamRequest.IAccessRequest & { subject: { plan?: unknown } }
    // Compared by identity alone: a getter of the row throws, as a relation that was not loaded does.
    expect([handed.resource === resource, handed.subject === subject]).toEqual([false, false])
    const { attributes, id, type } = handed.resource
    expect({ attributes: { status: attributes.status }, id, type }).toEqual(REQUEST.resource)
    expect([handed.subject.id, handed.subject.roles, handed.subject.plan]).toEqual(['u1', ['staff'], 'free'])
    expect(handed.subject.roles === subject.roles).toBe(false)
  })

  it('in can() and permissions(), with a row of the adapter as the attributes', async () => {
    const { attributes } = REQUEST.resource
    // The engine loads the subject itself here.
    for (const [field, value] of FIELDS.filter(([name]) => name !== 'subject.plan')) {
      for (const allowed of [false, true]) {
        const { adapter, engine, errors } = build(config, field, allowed ? 'another' : value)
        await adapter.assignRole('u1', 'helper', 'org-1')
        const team: IamPrimitives.Attributes = { team: 'red' }
        vi.spyOn(adapter, 'getSubjectAttributes').mockResolvedValue(asRow(team))

        const environment = asRow(REQUEST.environment)
        const resource = asRow({ ...REQUEST.resource, attributes: asRow(attributes) })
        expect([field, await engine.can('u1', 'read', resource, environment, 'org-1')]).toEqual([field, allowed])
        const check = { action: 'read', attributes: asRow(attributes), resource: 'post', resourceId: 'post-1' }
        const answers = await engine.permissions('u1', [{ ...check, scope: 'org-1' }], environment)
        expect([field, Object.values(answers)]).toEqual([field, [allowed]])
        expect(errors).toEqual([])
      }
    }
  })

  it('an environment keeps its own fields, and gets the clock, without being changed', async () => {
    class Visit {
      readonly city = 'Berlin'
      get country() {
        return this.city === 'Berlin' ? 'DE' : '??'
      }
    }
    const seen: unknown[] = []
    const afterEvaluate = ({ environment }: IamRequest.IAccessRequest) => {
      seen.push([environment?.city, environment?.country, typeof environment?.now])
    }
    const visit = new Visit() as unknown as IamRequest.IEnvironment
    for (const [field, value] of [['environment.city', 'Berlin'] as const, ['environment.country', 'DE'] as const]) {
      const { engine } = build(config, field, value, { afterEvaluate })
      expect(await engine.can('u1', 'read', REQUEST.resource, visit)).toBe(false)
    }
    const { engine } = build(config, 'environment.now', -1, { afterEvaluate })
    expect(await engine.can('u1', 'read', REQUEST.resource, visit)).toBe(true)
    expect(seen).toEqual(Array(3).fill(['Berlin', 'DE', 'number']))
    expect(Object.keys(visit)).toEqual(['city'])
  })
})

// SECURITY: `Object.assign` turns a `__proto__` key of a JSON body into inherited values, which the app reads.
describe.each(ENGINES)('%s: a value that is inherited', (_mode, config) => {
  /** `fields`, except that the one at `path` is inherited. */
  function poisoned<T extends object>(fields: T, path: string): T {
    const [name = '', rest] = path.split(/\.(.*)/)
    const { [name]: value, ...others } = fields as Record<string, unknown>
    if (rest !== undefined) return { ...fields, [name]: poisoned(value as object, rest) }
    return Object.assign(others, JSON.parse(JSON.stringify({ ['__proto__']: { [name]: value } }))) as T
  }
  const refusal = (field: string) => ({
    code: 'IAM_VALIDATION_FAILED',
    meta: { issues: [`\`${field}\` reads a field that is inherited`], kind: 'request' },
  })

  it.each(FIELDS)('is refused where a policy asks for it: %s', async (field, value) => {
    const { engine, errors } = build(config, field, value)
    expect(allowedOf(await engine.authorize(poisoned(REQUEST, field)))).toBe(false)
    expect(errors).toMatchObject([refusal(field)])
  })

  // The engine reads these itself: they choose the grants.
  it.each([
    'action',
    'environment',
    'resource',
    'resource.attributes',
    'resource.id',
    'resource.type',
    'scope',
    'subject',
    'subject.attributes',
    'subject.id',
    'subject.roles',
    'subject.scopedRoles',
  ])('is refused although no policy asks for it: %s', async (field) => {
    for (const beforeEvaluate of [undefined, (req: IamRequest.IAccessRequest) => poisoned(req, field)]) {
      const { engine, errors } = build(config, 'action', 'none', beforeEvaluate && { beforeEvaluate })
      const request = beforeEvaluate ? REQUEST : poisoned(REQUEST, field)
      expect(allowedOf(await engine.authorize(request))).toBe(false)
      expect(errors).toMatchObject([refusal(field)])
      expect(allowedOf(await build(config, 'action', 'none').engine.authorize(REQUEST))).toBe(true)
    }
  })

  it('is refused in what can() is given as well', async () => {
    const { adapter, engine, errors } = build(config, 'action', 'none')
    await adapter.assignRole('u1', 'staff')
    for (const field of ['attributes', 'id', 'type']) {
      expect(await engine.can('u1', 'read', poisoned(REQUEST.resource, field))).toBe(false)
      expect(errors.splice(0)).toMatchObject([refusal(`resource.${field}`)])
    }
    expect(await engine.can('u1', 'read', REQUEST.resource)).toBe(true)
  })
})

it('the exported evaluators refuse an inherited value as well', () => {
  const subject = Object.assign({ attributes: {}, id: 'u1' }, JSON.parse('{"__proto__":{"roles":["admin"]}}'))
  expect(() => iamEvaluate([], { ...REQUEST, subject })).toThrow('IAM_VALIDATION_FAILED')
  expect(iamEvaluate([], REQUEST).allowed).toBe(false)
})

// SECURITY: an app hands one subject it keeps for a session, or one resource it read, to many checks. What a hook
// writes to the request it is given applies to that check alone.
describe('what beforeEvaluate writes to the request stays in its check', () => {
  const MODES = ['production', 'development'] as const
  const roles: AccessControl.IRole[] = [
    { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
    { id: 'admin', name: 'Admin', permissions: [{ action: 'delete', resource: 'post' }] },
  ]
  const denyWhen = (field: string): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id: `deny-${field}`,
    name: `Deny on ${field}`,
    rules: [
      { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'a', priority: 0, resources: ['*'] },
      {
        actions: ['*'],
        conditions: { all: [{ field, operator: 'eq', value: true }] },
        effect: 'deny',
        id: 'd',
        priority: 0,
        resources: ['*'],
      },
    ],
  })

  // The probe of the audit: a break-glass hook pushed `admin` onto the caller's subject, and every later check of it,
  // break-glass or not, was an admin's.
  it.each(MODES)('a role it pushes onto a subject the caller built (%s)', async (mode) => {
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ roles }),
      hooks: {
        beforeEvaluate: (req) => {
          if (req.environment?.breakGlass === true) (req.subject.roles as string[]).push('admin')
          return req
        },
      },
      mode,
    })
    const post = { attributes: {}, type: 'post' }
    const subjects: IamRequest.ISubject[] = [
      { attributes: {}, id: 'u', roles: ['viewer'] },
      { attributes: { a: 1 }, id: 'u', roles: ['viewer'], scopedRoles: [] },
    ]
    for (const subject of subjects) {
      const before = structuredClone(subject)
      const glass = { action: 'delete', environment: { breakGlass: true }, resource: post, subject }
      expect(allowedOf(await engine.authorize(glass))).toBe(true)
      expect(subject).toEqual(before)
      const plain = { action: 'delete', environment: { breakGlass: false }, resource: post, subject }
      expect(allowedOf(await engine.authorize(plain))).toBe(false)
    }
  })

  it.each(MODES)('what it writes to the environment and the resource (%s)', async (mode) => {
    const adapter = new IamMemoryAdapter({
      policies: [denyWhen('environment.tainted'), denyWhen('resource.attributes.locked')],
      roles,
    })
    await adapter.assignRole('u', 'viewer')
    const engine = new IamEngine({
      adapter,
      hooks: {
        beforeEvaluate: (req) => {
          if (req.action === 'delete') {
            if (req.environment) (req.environment as Record<string, unknown>).tainted = true
            ;(req.resource.attributes as Record<string, unknown>).locked = true
          }
          return req
        },
      },
      mode,
    })
    const environment = { now: 5 }
    const resource = { attributes: {}, id: 'p1', type: 'post' }
    const subject = { attributes: {}, id: 'u', roles: ['viewer'] }
    await engine.authorize({ action: 'delete', environment, resource, subject })
    await engine.can('u', 'delete', resource, environment)
    expect([environment, resource]).toEqual([{ now: 5 }, { attributes: {}, id: 'p1', type: 'post' }])
    expect(allowedOf(await engine.authorize({ action: 'read', environment, resource, subject }))).toBe(true)
    expect(await engine.can('u', 'read', resource, environment)).toBe(true)
    // A batch shares one environment, and here one bag of attributes, between its checks.
    const attributes = {}
    const map = await engine.permissions(
      'u',
      [
        { action: 'delete', attributes, resource: 'post', resourceId: 'p1' },
        { action: 'read', attributes, resource: 'post', resourceId: 'p1' },
      ],
      environment,
    )
    expect(map).toEqual({ 'delete:post:p1': false, 'read:post:p1': true })
    expect([environment, attributes]).toEqual([{ now: 5 }, {}])
  })

  // A review's case: the copy was one level deep, so a list inside the environment a batch shares was the same list
  // in every check.
  it.each(MODES)('what it writes inside a list or an object of the environment and the resource (%s)', async (mode) => {
    const adapter = new IamMemoryAdapter({ roles })
    await adapter.assignRole('u', 'viewer')
    const seen: number[] = []
    const engine = new IamEngine({
      adapter,
      hooks: {
        beforeEvaluate: (req) => {
          const environment = req.environment as { flags: string[]; geo: { tainted?: boolean } }
          const attributes = req.resource.attributes as { labels: string[] }
          seen.push(environment.flags.length + attributes.labels.length)
          environment.flags.push('tainted')
          environment.geo.tainted = true
          attributes.labels.push('tainted')
          return req
        },
      },
      mode,
    })
    const environment = { flags: ['a'], geo: { country: 'NL' }, now: 5 }
    const attributes = { labels: ['x'] }
    await engine.permissions(
      'u',
      [
        { action: 'read', attributes, resource: 'post', resourceId: 'p1' },
        { action: 'read', attributes, resource: 'post', resourceId: 'p2' },
      ],
      environment,
    )
    const resource = { attributes, id: 'p1', type: 'post' }
    await engine.authorize({ action: 'read', environment, resource, subject: { attributes: {}, id: 'u', roles: [] } })
    await engine.can('u', 'read', resource, environment)
    expect(seen).toEqual([2, 2, 2, 2])
    expect([environment, attributes]).toEqual([{ flags: ['a'], geo: { country: 'NL' }, now: 5 }, { labels: ['x'] }])
  })
})

// A request whose scope changes while it is checked, as a class field the caller sets again or a getter over state
// another request changes, is checked at one scope: the scoped roles merged are those of the scope evaluated.
describe('authorize() reads the scope of a request once', () => {
  const freeze: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'acme-freeze',
    name: 'Acme freeze',
    rules: [
      {
        actions: ['delete'],
        conditions: { all: [{ field: 'scope', operator: 'eq', value: 'acme' }] },
        effect: 'deny',
        id: 'freeze',
        priority: 0,
        resources: ['post'],
      },
      { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'rest', priority: 0, resources: ['*'] },
    ],
  }
  const suspended: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'suspended',
    name: 'Suspended',
    rules: [
      { actions: ['*'], conditions: { all: [] }, effect: 'deny', id: 'ban', priority: 0, resources: ['*'] },
      { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'rest', priority: 0, resources: ['*'] },
    ],
    targets: { roles: ['suspended'] },
  }
  const roles: AccessControl.IRole[] = [
    { id: 'editor', name: 'Editor', permissions: [{ action: 'delete', resource: 'post' }] },
    { id: 'suspended', name: 'Suspended', permissions: [] },
  ]
  // A global editor, suspended in beta. In acme the freeze denies, and in beta the suspension.
  const subject = () => ({
    attributes: {},
    id: 'alice',
    roles: ['editor'],
    scopedRoles: [{ role: 'suspended', scope: 'beta' }],
  })
  const post = { attributes: {}, id: 'p1', type: 'post' }
  class AccessRequest {
    constructor(
      public subject: IamRequest.ISubject,
      public action: string,
      public resource: IamRequest.IResource,
      public scope?: string,
      public environment?: IamRequest.IEnvironment,
    ) {}
  }
  const SHAPES: [shape: string, build: () => { scope?: string } & IamRequest.IAccessRequest][] = [
    ['a plain object', () => ({ action: 'delete', resource: post, scope: 'acme', subject: subject() })],
    [
      'a plain object with environment.now',
      () => ({ action: 'delete', environment: { now: 5 }, resource: post, scope: 'acme', subject: subject() }),
    ],
    [
      'an object with no prototype',
      () => Object.assign(Object.create(null), { action: 'delete', resource: post, scope: 'acme', subject: subject() }),
    ],
    ['an instance of a class', () => new AccessRequest(subject(), 'delete', post, 'acme')],
    [
      'an instance of a class with environment.now',
      () => new AccessRequest(subject(), 'delete', post, 'acme', { now: 5 }),
    ],
  ]

  /** An engine whose rows are cached, so nothing is read between the call and the merge. */
  async function warmEngine(mode: 'production' | 'development') {
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ policies: [freeze, suspended], roles }), mode })
    await engine.authorize({ action: 'read', resource: post, subject: subject() })
    // Control: where neither applies, the editor deletes.
    const control = await engine.authorize({ action: 'delete', resource: post, scope: 'gamma', subject: subject() })
    expect(allowedOf(control)).toBe(true)
    return engine
  }

  it.each(['production', 'development'] as const)('set again while it is checked (%s)', async (mode) => {
    const engine = await warmEngine(mode)
    for (const [shape, build] of SHAPES) {
      const request = build()
      const decision = engine.authorize(request)
      request.scope = 'beta'
      expect([shape, allowedOf(await decision)]).toEqual([shape, false])
    }
  })

  it.each(['production', 'development'] as const)(
    'a getter that answers another scope each time (%s)',
    async (mode) => {
      const engine = await warmEngine(mode)
      for (const first of ['acme', 'beta']) {
        let reads = 0
        const request = Object.assign(Object.create(null), { action: 'delete', resource: post, subject: subject() })
        Object.defineProperty(request, 'scope', {
          enumerable: true,
          get: () => (reads++ === 0 ? first : first === 'acme' ? 'beta' : 'acme'),
        })
        expect([first, allowedOf(await engine.authorize(request))]).toEqual([first, false])
      }
    },
  )
})
