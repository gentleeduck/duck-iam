import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { iamEvaluate, iamEvaluatePolicy, iamEvaluatePolicyFast } from '../..'
import { type IamError, metaOf } from '../../errors'
import { explainEvaluation } from '../../explain'
import type { AccessControl, IamRequest } from '../../types'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

// SECURITY: a catch-all route hands over its parameter as a list, and a list equals no text. A deny that names the value
// was skipped, while an allow on the type still applied. So each field that holds text must hold text.

const rule = (id: string, extra: Partial<AccessControl.IRule>): AccessControl.IRule => ({
  actions: ['*'],
  conditions: { all: [] },
  effect: 'allow',
  id,
  priority: 0,
  resources: ['*'],
  ...extra,
})
const is = (field: string, value: string): Partial<AccessControl.IRule> => ({
  conditions: { all: [{ field, operator: 'eq', value }] },
  effect: 'deny',
})

/** Everybody may do everything, except what one rule names. */
const policyDenying = (denies: Partial<AccessControl.IRule>): AccessControl.IPolicy => ({
  algorithm: 'deny-overrides',
  id: 'guard',
  name: 'Guard',
  rules: [rule('allow-all', {}), rule('the-deny', { effect: 'deny', ...denies })],
})

const REQUEST = {
  action: 'read',
  resource: { attributes: {}, id: 'post-1', type: 'post' },
  scope: 'org-1',
  subject: { attributes: {}, id: 'u1', roles: ['staff'] },
} satisfies IamRequest.IAccessRequest

/** A field, the deny that names its value, and the request with something else in that field. */
const FIELDS: [field: string, denies: Partial<AccessControl.IRule>, request: (value: unknown) => unknown][] = [
  ['action', { actions: ['read'] }, (action) => ({ ...REQUEST, action })],
  ['resource.type', { resources: ['post'] }, (type) => ({ ...REQUEST, resource: { ...REQUEST.resource, type } })],
  ['resource.id', is('resource.id', 'post-1'), (id) => ({ ...REQUEST, resource: { ...REQUEST.resource, id } })],
  ['scope', is('scope', 'org-1'), (scope) => ({ ...REQUEST, scope })],
  ['subject.id', is('subject.id', 'u1'), (id) => ({ ...REQUEST, subject: { ...REQUEST.subject, id } })],
]
const TEXT: Record<string, string> = {
  action: 'read',
  'resource.id': 'post-1',
  'resource.type': 'post',
  scope: 'org-1',
  'subject.id': 'u1',
}
const ENGINES = [
  ['production', { mode: 'production' }],
  ['development', { mode: 'development' }],
  ['first-applicable', { mode: 'development', policyCombine: 'first-applicable' }],
] as const

function build(config: object, policies: AccessControl.IPolicy[], hooks: IamEngineTypes.IHooks = {}) {
  const errors: unknown[] = []
  // In production the same calls answer with a boolean, which `allowedOf` reads as well.
  const adapter = new IamMemoryAdapter<string, string, string, string>({
    assignments: { u1: ['staff'] },
    policies,
    roles: [{ id: 'staff', name: 'Staff', permissions: [{ action: '*', resource: '*' }] }],
  })
  const engine = new IamEngine<string, string, string, string, 'development'>({
    adapter,
    hooks: { ...hooks, onError: (err) => void errors.push(problemOf(err)) },
    ...config,
  })
  return { adapter, engine, errors }
}
const problemOf = (err: unknown): unknown => metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED')
const allowedOf = (result: boolean | AccessControl.IDecision) => (typeof result === 'boolean' ? result : result.allowed)
const refusal = (field: string, what = 'a string') => ({ issues: [`\`${field}\` is not ${what}`], kind: 'request' })

describe('a request field that holds something else than text', () => {
  const CASES = ENGINES.flatMap(([mode, config]) =>
    FIELDS.flatMap(([field, denies, request]) =>
      [
        ['a list', [TEXT[field]]],
        ['a number', 5],
        ['an object', { id: TEXT[field] }],
        ['boxed text', Object(TEXT[field])],
      ].map(([what, value]) => [mode, field, what as string, { config, denies, request, value }] as const),
    ),
  )

  it.each(CASES)(
    '%s: `%s` as %s denies and says so',
    async (_mode, field, _what, { config, denies, request, value }) => {
      const { engine, errors } = build(config, [policyDenying(denies)])
      expect(allowedOf(await engine.authorize(request(value) as IamRequest.IAccessRequest))).toBe(false)
      expect(errors).toEqual([refusal(field)])
    },
  )

  it.each(FIELDS)('CONTROL: the deny on `%s` applies to the text itself', async (field, denies, request) => {
    const { engine, errors } = build({ mode: 'production' }, [policyDenying(denies)])
    expect(allowedOf(await engine.authorize(request(TEXT[field]) as IamRequest.IAccessRequest))).toBe(false)
    expect(allowedOf(await engine.authorize(request('other') as IamRequest.IAccessRequest))).toBe(true)
    expect(errors).toEqual([])
  })

  it.each(['resource.id', 'scope', 'subject.id'])('a `%s` that is left out, or `null`, is none', async (name) => {
    const [, , request] = FIELDS.find(([field]) => field === name) as (typeof FIELDS)[number]
    for (const [, config] of ENGINES) {
      const { engine, errors } = build(config, [])
      for (const none of [undefined, null]) {
        expect(allowedOf(await engine.authorize(request(none) as IamRequest.IAccessRequest))).toBe(true)
      }
      expect(errors).toEqual([])
    }
  })

  it.each(['action', 'resource.type'])(
    'a missing `%s` is refused, even where every role grants everything',
    async (name) => {
      const [, , request] = FIELDS.find(([field]) => field === name) as (typeof FIELDS)[number]
      for (const [, config] of ENGINES) {
        const { engine, errors } = build(config, [])
        expect(allowedOf(await engine.authorize(request(undefined) as IamRequest.IAccessRequest))).toBe(false)
        expect(errors).toEqual([refusal(name)])
      }
    },
  )
})

describe('every way into the engine refuses it', () => {
  const id = ['post-1'] as unknown as string
  const LISTED = { attributes: {}, id, type: 'post' }
  const DENY_POST_1 = [policyDenying(is('resource.id', 'post-1'))]

  it.each(ENGINES)('%s: can() and check()', async (_mode, config) => {
    const { engine, errors } = build(config, DENY_POST_1)
    expect(await engine.can('u1', 'read', LISTED)).toBe(false)
    expect(allowedOf(await engine.check('u1', 'read', LISTED))).toBe(false)
    expect(errors).toEqual([refusal('resource.id'), refusal('resource.id')])
  })

  it('explain() rejects, as the check is denied', async () => {
    const { engine } = build({ mode: 'development' }, DENY_POST_1)
    const problem = engine.explain('u1', 'read', LISTED).catch(problemOf)
    expect(await problem).toEqual(refusal('resource.id'))
  })

  it.each(ENGINES)('%s: `beforeEvaluate` may turn it into text', async (_mode, config) => {
    const beforeEvaluate = (req: IamRequest.IAccessRequest) => ({
      ...req,
      resource: { ...req.resource, id: String(req.resource.id) },
    })
    const { engine, errors } = build(config, [policyDenying(is('resource.id', '7'))], { beforeEvaluate })
    const post = (id: unknown) => ({ attributes: {}, id: id as string, type: 'post' })
    expect(await engine.can('u1', 'read', post(7))).toBe(false)
    expect(await engine.can('u1', 'read', post(8))).toBe(true)
    expect(errors).toEqual([])
  })

  it('a scope that is a list is refused before it is looked up among the scoped roles', async () => {
    const scope = ['org-1'] as unknown as string
    // Too late to turn it into text: the role in that scope would be missing.
    const beforeEvaluate = (req: IamRequest.IAccessRequest) => ({ ...req, scope: String(req.scope) })
    for (const scopeMode of ['flat', 'hierarchical'] as const) {
      const { engine, errors } = build({ mode: 'development', scopeMode }, [], { beforeEvaluate })
      await engine.admin.assignRole('u1', 'staff', 'org-1')
      expect(await engine.can('u1', 'read', REQUEST.resource, undefined, scope)).toBe(false)
      expect(errors).toEqual([refusal('scope')])
      const problem = engine.explain('u1', 'read', REQUEST.resource, undefined, scope).catch(problemOf)
      expect(await problem).toEqual(refusal('scope'))
      expect(await engine.getEffectiveRoles('u1', scope).catch(problemOf)).toEqual(refusal('scope'))
    }
  })

  // SECURITY: none of the adapters here writes an assignment at an empty scope, and an empty scope in a request is most
  // often one that went missing. Two mistakes must not add up to a grant.
  it.each(ENGINES)('%s: a role assigned at an empty scope is held by nobody', async (_mode, config) => {
    for (const scopeMode of ['flat', 'hierarchical'] as const) {
      const { adapter, engine, errors } = build({ ...config, scopeMode }, [])
      adapter.getSubjectRoles = async () => []
      for (const [scope, held] of [
        ['org-1', true],
        ['', false],
      ] as const) {
        const scopedRoles = [{ role: 'staff', scope }]
        adapter.getSubjectScopedRoles = async () => scopedRoles
        engine.cache.invalidateSubject('u1')
        const { resource } = REQUEST
        expect(await engine.can('u1', 'read', resource, undefined, scope)).toBe(held)
        expect(allowedOf(await engine.check('u1', 'read', resource, undefined, scope))).toBe(held)
        const subject = { attributes: {}, id: 'u1', roles: [], scopedRoles }
        expect(allowedOf(await engine.authorize({ ...REQUEST, scope, subject }))).toBe(held)
        const answers = await engine.permissions('u1', [{ action: 'read', resource: 'post', scope }])
        expect(answers).toEqual({ [`@${scope}:read:post`]: held })
        expect(await engine.getEffectiveRoles('u1', scope)).toEqual(held ? ['staff'] : [])
        if (config.mode === 'development') {
          expect((await engine.explain('u1', 'read', resource, undefined, scope)).decision.allowed).toBe(held)
        }
      }
      expect(errors).toEqual([])
    }
  })

  // `''` is a parent of `.x` and of `.`, the way `org-1` is a parent of `org-1.x`.
  it.each(ENGINES)('%s: nor at a scope below an empty one', async (_mode, config) => {
    for (const scopeCombine of ['union', 'override'] as const) {
      const { adapter, engine, errors } = build({ ...config, scopeCombine, scopeMode: 'hierarchical' }, [])
      adapter.getSubjectRoles = async () => []
      adapter.getSubjectScopedRoles = async () => [{ role: 'staff', scope: '' }]
      for (const scope of ['.x', '.', '.x.y']) {
        const { resource } = REQUEST
        expect(await engine.can('u1', 'read', resource, undefined, scope)).toBe(false)
        const answers = await engine.permissions('u1', [{ action: 'read', resource: 'post', scope }])
        expect(answers).toEqual({ [`@${scope}:read:post`]: false })
        expect(await engine.getEffectiveRoles('u1', scope)).toEqual([])
        if (config.mode === 'development') {
          expect((await engine.explain('u1', 'read', resource, undefined, scope)).decision.allowed).toBe(false)
        }
      }
      // Control: the same role assigned at `.` is held below it.
      adapter.getSubjectScopedRoles = async () => [{ role: 'staff', scope: '.' }]
      engine.cache.invalidateSubject('u1')
      expect(await engine.can('u1', 'read', REQUEST.resource, undefined, '..x')).toBe(true)
      expect(errors).toEqual([])
    }
  })

  // The answers are kept under the text of each check, so a check without it is a caller bug, as a batch too large is.
  it.each(ENGINES)('%s: permissions() throws and names the check', async (_mode, config) => {
    const { engine } = build(config, [])
    const good = { action: 'read', resource: 'post', resourceId: 'post-1', scope: 'org-1' }
    expect(await engine.permissions('u1', [good])).toEqual({ '@org-1:read:post:post-1': true })
    for (const field of ['action', 'resource', 'resourceId', 'scope'] as const) {
      for (const value of [[good[field]], 5, { id: good[field] }, Object(good[field])]) {
        const problem = engine.permissions('u1', [good, { ...good, [field]: value }]).catch(problemOf)
        expect(await problem).toEqual(refusal(`checks[1].${field}`))
      }
    }
  })

  it.each(ENGINES)('%s: permissions() reads `null` as none', async (_mode, config) => {
    const { engine, errors } = build(config, [])
    const none = null as unknown as undefined
    const check = { action: 'read', resource: 'post', resourceId: none, scope: none }
    expect(await engine.permissions('u1', [check])).toEqual({ 'read:post': true })
    expect(errors).toEqual([])
  })

  it.each(ENGINES)('%s: what `beforeEvaluate` returns, also in permissions()', async (_mode, config) => {
    const beforeEvaluate = (req: IamRequest.IAccessRequest) => ({ ...req, resource: LISTED })
    const { engine, errors } = build(config, DENY_POST_1, { beforeEvaluate })
    expect(await engine.can('u1', 'read', { attributes: {}, id: 'post-2', type: 'post' })).toBe(false)
    expect(await engine.permissions('u1', [{ action: 'read', resource: 'post' }])).toEqual({ 'read:post': false })
    expect(errors).toEqual([refusal('resource.id'), refusal('resource.id')])
  })

  it('the evaluators that run without an engine throw', () => {
    const [policy] = DENY_POST_1 as [AccessControl.IPolicy]
    const request = { ...REQUEST, resource: LISTED }
    for (const evaluate of [
      () => iamEvaluate([policy], request),
      () => iamEvaluatePolicy(policy, request),
      () => iamEvaluatePolicyFast(policy, request),
      () =>
        explainEvaluation([policy], request, 'deny', { originalRoles: [], scopedRolesApplied: [], subjectId: 'u1' }),
    ]) {
      let error: unknown
      try {
        evaluate()
      } catch (err) {
        error = err
      }
      expect(problemOf(error)).toEqual(refusal('resource.id'))
    }
  })
})

// SECURITY: `targets.roles: ['banned']` looks for that text in a list. Anything else is read as not being banned.
describe('the roles of a subject that are not a list of text', () => {
  const BANNED: AccessControl.IPolicy = { ...policyDenying({}), targets: { roles: ['banned'] } }
  const OPEN: AccessControl.IPolicy = { ...policyDenying({}), id: 'open', rules: [rule('allow-all', {})] }
  const withSubject = (subject: object) =>
    ({ ...REQUEST, subject: { ...REQUEST.subject, ...subject } }) as IamRequest.IAccessRequest

  const NOT_A_LIST = [
    ['text', 'banned'],
    ['an object', { 0: 'banned' }],
    ['a number', 5],
  ] as const
  const NOT_TEXT = [
    ['a list', ['banned']],
    ['a row', { id: 'banned' }],
    ['nothing', undefined],
  ] as const

  it.each(ENGINES)('%s: `subject.roles`', async (_mode, config) => {
    const { engine, errors } = build(config, [BANNED, OPEN])
    const allowed = async (roles: unknown) => allowedOf(await engine.authorize(withSubject({ roles })))
    expect(await allowed(['staff'])).toBe(true)
    expect(await allowed(['staff', 'banned'])).toBe(false)
    expect(errors).toEqual([])
    for (const [, roles] of NOT_A_LIST) expect(await allowed(roles)).toBe(false)
    for (const [, role] of NOT_TEXT) expect(await allowed(['staff', role])).toBe(false)
    expect(errors).toEqual([
      ...NOT_A_LIST.map(() => refusal('subject.roles', 'an array')),
      ...NOT_TEXT.map(() => refusal('subject.roles[1]')),
    ])
  })

  it.each(ENGINES)('%s: `subject.roles`, when a scoped role is added to them', async (_mode, config) => {
    const { engine, errors } = build(config, [BANNED, OPEN])
    const scopedRoles = [{ role: 'staff', scope: 'org-1' }]
    const allowed = async (roles: unknown) => allowedOf(await engine.authorize(withSubject({ roles, scopedRoles })))
    expect(await allowed(['staff'])).toBe(true)
    expect(await allowed(['banned'])).toBe(false)
    expect(errors).toEqual([])
    // Added to a list, text turns into its letters.
    expect(await allowed('banned')).toBe(false)
    expect(await allowed([['banned']])).toBe(false)
    expect(errors).toEqual([refusal('subject.roles', 'an array'), refusal('subject.roles[0]')])
  })

  it.each(ENGINES)('%s: holds no roles when they are left out', async (_mode, config) => {
    const { engine, errors } = build(config, [])
    expect(allowedOf(await engine.authorize(withSubject({ roles: ['staff'] })))).toBe(true)
    for (const roles of [undefined, null]) {
      expect(allowedOf(await engine.authorize(withSubject({ roles })))).toBe(false)
    }
    expect(errors).toEqual([])
  })

  it.each(ENGINES)('%s: `subject.scopedRoles`, for a request that names a scope', async (_mode, config) => {
    const { engine, errors } = build(config, [BANNED, OPEN])
    const allowed = async (scopedRoles: unknown, scope?: string) =>
      allowedOf(await engine.authorize({ ...withSubject({ scopedRoles }), scope }))
    expect(await allowed([{ role: 'banned', scope: 'org-1' }], 'org-1')).toBe(false)
    expect(await allowed([{ role: 'banned', scope: 'org-2' }], 'org-1')).toBe(true)
    expect(await allowed([{ role: 'banned', scope: null }], 'org-1')).toBe(true)
    expect(errors).toEqual([])

    const unreadable = [
      [{ banned: 'org-1' }, refusal('subject.scopedRoles', 'an array')],
      [[null], refusal('subject.scopedRoles[0].role')],
      [[{ roleId: 'banned', scope: 'org-1' }], refusal('subject.scopedRoles[0].role')],
      [
        [
          { role: 'staff', scope: 'org-1' },
          { role: 'banned', scope: ['org-1'] },
        ],
        refusal('subject.scopedRoles[1].scope'),
      ],
    ] as const
    for (const [scopedRoles] of unreadable) {
      expect(await allowed(scopedRoles, 'org-1')).toBe(false)
      // Without a scope nobody reads them.
      expect(await allowed(scopedRoles)).toBe(true)
    }
    expect(errors).toEqual(unreadable.map(([, problem]) => problem))
  })

  it.each(ENGINES)('%s: what a custom adapter answers', async (_mode, config) => {
    const { adapter, engine, errors } = build({ ...config, cacheTTL: 0 }, [BANNED, OPEN])
    const allowed = async (roles: unknown, scopedRoles: unknown = []) => {
      vi.spyOn(adapter, 'getSubjectRoles').mockResolvedValue(roles as string[])
      vi.spyOn(adapter, 'getSubjectScopedRoles').mockResolvedValue(scopedRoles as IamRequest.IScopedRole[])
      return allowedOf(await engine.can('u1', 'read', REQUEST.resource, undefined, 'org-1'))
    }
    expect(await allowed(['banned'])).toBe(false)
    expect(await allowed(['staff'], [{ role: 'banned', scope: 'org-1' }])).toBe(false)
    expect(await allowed(['staff'])).toBe(true)
    expect(errors).toEqual([])

    for (const [, roles] of NOT_A_LIST) expect(await allowed(roles)).toBe(false)
    for (const [, role] of NOT_TEXT) expect(await allowed(['staff', role])).toBe(false)
    expect(await allowed(['staff'], [{ roleId: 'banned', scope: 'org-1' }])).toBe(false)
    expect(await allowed(['staff'], [{ role: 'banned', scope: 7 }])).toBe(false)
    expect(errors).toEqual([
      ...NOT_A_LIST.map(() => refusal('assignedRoles', 'an array')),
      ...NOT_TEXT.map(() => refusal('assignedRoles[1]')),
      refusal('subject.scopedRoles[0].role'),
      refusal('subject.scopedRoles[0].scope'),
    ])
  })
})

// SECURITY: an attribute can arrive as another type than its rule reads: a Postgres `numeric` as text, a MySQL boolean as
// `1`, a timestamp as a `Date`. Each answered `false` or read as missing, so the deny was skipped.
describe('a deny on an attribute that arrives as another type', () => {
  const CASES: [what: string, deny: AccessControl.ICondition, value: unknown][] = [
    ['a Postgres numeric read as text', { field: 'resource.attributes.v', operator: 'gt', value: 1000 }, '5000'],
    ['a MySQL boolean read as 1', { field: 'resource.attributes.v', operator: 'eq', value: true }, 1],
    ['a timestamp read as a Date', { field: 'resource.attributes.v', operator: 'exists' }, new Date(0)],
    ['a list of objects', { field: 'resource.attributes.v', operator: 'contains', value: 'a' }, [{ id: 'a' }]],
  ]
  const asked = (value: unknown) => ({ attributes: { v: value }, id: 'post-1', type: 'post' }) as never
  const denying = (condition: AccessControl.ICondition) => [policyDenying({ conditions: { all: [condition] } })]

  it.each(ENGINES)('%s: still denies', async (_mode, config) => {
    for (const [what, condition, value] of CASES) {
      const { engine } = build(config, denying(condition))
      expect([what, await engine.can('u1', 'read', asked(value))]).toEqual([what, false])
    }
  })

  // Control: the policy allows everything else, so the answers above come from the deny.
  it.each(ENGINES)('%s: CONTROL: allows when the attribute is absent', async (_mode, config) => {
    for (const [what, condition] of CASES) {
      const { engine } = build(config, denying(condition))
      expect([what, await engine.can('u1', 'read', asked(undefined))]).toEqual([what, true])
    }
  })

  it('explain() answers as the check does', async () => {
    for (const [what, condition, value] of CASES) {
      const { engine } = build({ mode: 'development' }, denying(condition))
      const explained = await engine.explain('u1', 'read', asked(value))
      expect([what, explained.decision.allowed]).toEqual([what, false])
    }
  })

  // SECURITY: `deletedAt not_exists` allowed a row whose `deletedAt` is a Date, since a Date read as missing.
  it.each(ENGINES)('%s: an allow that asks for an absent field does not take a Date for one', async (_mode, config) => {
    const liveOnly = rule('live-only', {
      conditions: { all: [{ field: 'resource.attributes.v', operator: 'not_exists' }] },
    })
    const { engine } = build(config, [{ ...policyDenying({}), rules: [liveOnly] }])
    expect(await engine.can('u1', 'read', asked(new Date(0)))).toBe(false)
    expect(await engine.can('u1', 'read', asked(undefined))).toBe(true)
  })
})

// SECURITY: a store keeps text as UTF-8, where half of a surrogate pair becomes U+FFFD. A scope that comes from the client,
// looked up in the app's own SQL, then names `org\uFFFD`, while the request names `org\uD800`: a ban held at the first
// was skipped at the second, and the app read the request as one in the first.
describe('a request field that holds text that is not well-formed', () => {
  const HALVES = ['\uD800', '\uDBFF', '\uDFFF', 'a\uDC00b']
  const notWellFormed = (field: string) => ({
    issues: [expect.stringMatching(new RegExp(`^\`${field.replace(/[.[\]]/g, '\\$&')}\` is not well-formed text: `))],
    kind: 'request',
  })

  // The two an app looks up in its own store. Each check costs a call, so the others are left alone.
  const CHECKED = FIELDS.filter(([field]) => field === 'resource.id' || field === 'scope')
  const CASES = ENGINES.flatMap(([mode, config]) =>
    CHECKED.flatMap(([field, denies, request]) =>
      HALVES.map(
        (half) => [mode, field, JSON.stringify(half), { config, denies, request, value: `x${half}` }] as const,
      ),
    ),
  )

  it.each(CASES)('%s: `%s` holding %s denies and says so', async (_mode, field, _half, { config, request, value }) => {
    const { engine, errors } = build(config, [])
    expect(allowedOf(await engine.authorize(request(value) as IamRequest.IAccessRequest))).toBe(false)
    expect(errors).toEqual([notWellFormed(field)])
  })

  it.each(ENGINES)('%s: a check in a scope held as U+FFFD cannot skip the ban kept there', async (_mode, config) => {
    const BAN: AccessControl.IPolicy = { ...policyDenying({}), id: 'ban', targets: { roles: ['banned'] } }
    const { adapter, engine, errors } = build(config, [BAN])
    await adapter.saveRole({ id: 'banned', name: 'Banned', permissions: [] })
    await adapter.assignRole('u1', 'banned', 'org\uFFFD')
    const { resource } = REQUEST
    expect(await engine.can('u1', 'read', resource, undefined, 'org\uFFFD')).toBe(false)
    expect(errors).toEqual([])
    for (const scope of ['org\uD800', 'org\uDBFF']) {
      expect(await engine.can('u1', 'read', resource, undefined, scope)).toBe(false)
      expect(allowedOf(await engine.check('u1', 'read', resource, undefined, scope))).toBe(false)
    }
    expect(errors).toEqual(Array.from({ length: 4 }, () => notWellFormed('scope')))
    // Control: elsewhere the role grants what it grants.
    expect(await engine.can('u1', 'read', resource, undefined, 'org-1')).toBe(true)
  })

  it.each(ENGINES)('%s: so is a check on such a resource id', async (_mode, config) => {
    const { engine, errors } = build(config, [])
    expect(await engine.can('u1', 'read', { attributes: {}, id: 'post\uD800', type: 'post' })).toBe(false)
    expect(allowedOf(await engine.check('u1', 'read', { attributes: {}, id: 'post\uDBFF', type: 'post' }))).toBe(false)
    expect(errors).toEqual([notWellFormed('resource.id'), notWellFormed('resource.id')])
  })

  it.each(ENGINES)('%s: permissions() denies such a check and answers the others', async (_mode, config) => {
    const { engine, errors } = build(config, [])
    const answers = await engine.permissions('u1', [
      { action: 'read', resource: 'post', scope: 'org\uD800' },
      { action: 'read', resource: 'post', scope: 'org-1' },
    ])
    expect(answers).toEqual({ '@org\uD800:read:post': false, '@org-1:read:post': true })
    expect(errors).toEqual([notWellFormed('scope')])
  })

  it('explain() and getEffectiveRoles() reject, and the evaluators without an engine throw', async () => {
    const { engine } = build({ mode: 'development' }, [])
    const { resource } = REQUEST
    expect(await engine.explain('u1', 'read', resource, undefined, 'org\uD800').catch(problemOf)).toEqual(
      notWellFormed('scope'),
    )
    expect(await engine.getEffectiveRoles('u1', 'org\uD800').catch(problemOf)).toEqual(notWellFormed('scope'))
    const request = { ...REQUEST, scope: 'org\uD800' }
    const policy = policyDenying({})
    for (const evaluate of [() => iamEvaluate([policy], request), () => iamEvaluatePolicyFast(policy, request)]) {
      let error: unknown
      try {
        evaluate()
      } catch (err) {
        error = err
      }
      expect(problemOf(error)).toEqual(notWellFormed('scope'))
    }
  })

  // SECURITY: the scoped roles are merged for the scope the request names, before `beforeEvaluate` runs. A hook that
  // then turns `org\uD800` into `org\uFFFD` passed the check after it, while the ban held at `org\uFFFD` was never
  // merged: a wrong allow.
  describe('a scope a hook makes well-formed after the scoped roles were merged', () => {
    const BAN: AccessControl.IPolicy = { ...policyDenying({}), id: 'ban', targets: { roles: ['banned'] } }
    const asStored = (req: IamRequest.IAccessRequest) => ({
      ...req,
      scope: req.scope?.replace(/[\uD800-\uDFFF]/gu, '\uFFFD'),
    })
    const banned = async (config: object) => {
      const built = build(config, [BAN], { beforeEvaluate: asStored })
      await built.adapter.saveRole({ id: 'banned', name: 'Banned', permissions: [] })
      await built.adapter.assignRole('u1', 'banned', 'org\uFFFD')
      return built
    }
    const { resource } = REQUEST

    it.each(ENGINES)('%s: can(), check() and permissions() deny', async (_mode, config) => {
      for (const scopeMode of ['flat', 'hierarchical'] as const) {
        const { engine, errors } = await banned({ ...config, scopeMode })
        expect(await engine.can('u1', 'read', resource, undefined, 'org\uD800')).toBe(false)
        expect(allowedOf(await engine.check('u1', 'read', resource, undefined, 'org\uD800'))).toBe(false)
        const answers = await engine.permissions('u1', [{ action: 'read', resource: 'post', scope: 'org\uD800' }])
        expect(answers).toEqual({ '@org\uD800:read:post': false })
        expect(errors).toEqual(Array.from({ length: 3 }, () => notWellFormed('scope')))
      }
    })

    it.each(ENGINES)('%s: authorize() denies a subject it was handed', async (_mode, config) => {
      const { engine, errors } = await banned(config)
      const subject = {
        attributes: {},
        id: 'u1',
        roles: ['staff'],
        scopedRoles: [{ role: 'banned', scope: 'org\uFFFD' }],
      }
      expect(allowedOf(await engine.authorize({ ...REQUEST, scope: 'org\uD800', subject }))).toBe(false)
      expect(errors).toEqual([notWellFormed('scope')])
    })

    it('explain() rejects', async () => {
      const { engine } = await banned({ mode: 'development' })
      const problem = engine.explain('u1', 'read', resource, undefined, 'org\uD800').catch(problemOf)
      expect(await problem).toEqual(notWellFormed('scope'))
    })

    it.each(ENGINES)('CONTROL: %s: the ban applies where the request names its scope', async (_mode, config) => {
      const { engine, errors } = await banned(config)
      expect(await engine.can('u1', 'read', resource, undefined, 'org\uFFFD')).toBe(false)
      expect(await engine.can('u1', 'read', resource, undefined, 'org-1')).toBe(true)
      expect(errors).toEqual([])
    })
  })

  // A subject the caller built was never looked up by its id, so the engine checks its text as it checks the request's.
  describe('a subject the caller built', () => {
    const SUBJECTS = [
      ['subject.id', { id: 'u\uD800' }],
      ['subject.roles[1]', { roles: ['staff', 'banned\uDFFF'] }],
      // In a scope the request does not name, so the role is not merged into `subject.roles`, which would name it there.
      ['subject.scopedRoles[0].role', { scopedRoles: [{ role: 'banned\uDBFF', scope: 'org-2' }] }],
      ['subject.scopedRoles[1].scope', { scopedRoles: [{ role: 'staff' }, { role: 'banned', scope: 'org\uDC00' }] }],
    ] as const
    const withSubject = (fields: object) =>
      ({ ...REQUEST, subject: { ...REQUEST.subject, ...fields } }) as IamRequest.IAccessRequest

    it.each(ENGINES)('%s: authorize() denies and says which field', async (_mode, config) => {
      const { engine, errors } = build(config, [])
      for (const [, fields] of SUBJECTS) {
        expect(allowedOf(await engine.authorize(withSubject(fields)))).toBe(false)
      }
      expect(errors).toEqual(SUBJECTS.map(([field]) => notWellFormed(field)))
    })

    it('the evaluators that run without an engine throw', () => {
      const policy = policyDenying({})
      for (const [field, fields] of SUBJECTS) {
        const request = withSubject(fields)
        for (const evaluate of [
          () => iamEvaluate([policy], request),
          () => iamEvaluatePolicy(policy, request),
          () => iamEvaluatePolicyFast(policy, request),
          () =>
            explainEvaluation([policy], request, 'deny', {
              originalRoles: [],
              scopedRolesApplied: [],
              subjectId: 'u1',
            }),
        ]) {
          let error: unknown
          try {
            evaluate()
          } catch (err) {
            error = err
          }
          expect(problemOf(error)).toEqual(notWellFormed(field))
        }
      }
    })

    it.each(ENGINES)('CONTROL: %s: a subject with a whole pair in each field is allowed', async (_mode, config) => {
      const { engine, errors } = build(config, [])
      const subject = {
        attributes: {},
        id: 'u\u{1F986}',
        roles: ['staff', 'duck\u{1F986}'],
        scopedRoles: [{ role: 'duck\u{1F986}', scope: 'org\u{1F986}' }],
      }
      expect(allowedOf(await engine.authorize({ ...REQUEST, subject }))).toBe(true)
      expect(errors).toEqual([])
    })
  })

  // Control: a whole pair is one character, like any other.
  it.each(CHECKED)('CONTROL: the deny on `%s` applies to text with a whole pair', async (field, denies, request) => {
    const text = `${TEXT[field]}\u{1F986}`
    const named = JSON.parse(JSON.stringify(denies).replaceAll(JSON.stringify(TEXT[field]), JSON.stringify(text)))
    const { engine, errors } = build({ mode: 'production' }, [policyDenying(named)])
    expect(allowedOf(await engine.authorize(request(text) as IamRequest.IAccessRequest))).toBe(false)
    expect(allowedOf(await engine.authorize(request('other') as IamRequest.IAccessRequest))).toBe(true)
    expect(errors).toEqual([])
  })
})

// SECURITY: bun:sqlite drops a U+FEFF or U+FFFE at the start of a text it binds, U+FFFE swapping the bytes of the rest,
// and Node's node:sqlite reads a text only up to U+0000. An app that looks a resource id or a scope from the client up
// there reads `\uFEFFsecret` and `secret\u0000x` as `secret`, while a deny on `secret` missed them, so the app served
// the row the deny was for.
describe('a request field that holds U+0000, or starts with U+FEFF or U+FFFE', () => {
  const swapped = [...'secret'].map((c) => String.fromCharCode(c.charCodeAt(0) << 8)).join('')
  const CUT = ['\uFEFFsecret', '\uFFFEsecret', `\uFFFE${swapped}`, 'secret\u0000', 'secret\u0000x']
  const cutText = (field: string) => ({
    issues: [
      expect.stringMatching(
        new RegExp(
          `^\`${field.replace(/[.[\]]/g, '\\$&')}\` must not hold U\\+0000 or start with U\\+FEFF or U\\+FFFE: `,
        ),
      ),
    ],
    kind: 'request',
  })
  const secret: Record<string, Partial<AccessControl.IRule>> = {
    'resource.id': is('resource.id', 'secret'),
    scope: is('scope', 'secret'),
    'subject.id': is('subject.id', 'secret'),
  }
  // A subject the caller built was never looked up by its id, so its id is checked as the request's text is.
  const CHECKED = FIELDS.filter(([field]) => field in secret)
  const CASES = ENGINES.flatMap(([mode, config]) =>
    CHECKED.flatMap(([field, , request]) =>
      CUT.map((text) => [mode, field, JSON.stringify(text), { config, request, text }] as const),
    ),
  )

  it.each(CASES)('%s: `%s` holding %s denies and says so', async (_mode, field, _text, { config, request, text }) => {
    const { engine, errors } = build(config, [policyDenying(secret[field] as Partial<AccessControl.IRule>)])
    expect(allowedOf(await engine.authorize(request(text) as IamRequest.IAccessRequest))).toBe(false)
    expect(errors).toEqual([cutText(field)])
  })

  it.each(CHECKED)('CONTROL: the deny on `%s` applies to the text itself', async (field, _denies, request) => {
    const { engine, errors } = build({ mode: 'production' }, [
      policyDenying(secret[field] as Partial<AccessControl.IRule>),
    ])
    expect(allowedOf(await engine.authorize(request('secret') as IamRequest.IAccessRequest))).toBe(false)
    expect(allowedOf(await engine.authorize(request('other') as IamRequest.IAccessRequest))).toBe(true)
    expect(errors).toEqual([])
  })

  it.each(ENGINES)(
    '%s: can(), check() and permissions() deny, explain() and getEffectiveRoles() reject',
    async (_mode, config) => {
      const { engine, errors } = build(config, [])
      const post = (id: string) => ({ attributes: {}, id, type: 'post' })
      expect(await engine.can('u1', 'read', post('\uFEFFsecret'))).toBe(false)
      expect(allowedOf(await engine.check('u1', 'read', post('secret\u0000x')))).toBe(false)
      expect(await engine.can('u1', 'read', REQUEST.resource, undefined, '\uFFFEacme')).toBe(false)
      const answers = await engine.permissions('u1', [
        { action: 'read', resource: 'post', scope: 'acme\u0000x' },
        { action: 'read', resource: 'post', resourceId: '\uFEFFsecret' },
        { action: 'read', resource: 'post', scope: 'org-1' },
      ])
      expect(answers).toEqual({
        '@acme\u0000x:read:post': false,
        'read:post:\uFEFFsecret': false,
        '@org-1:read:post': true,
      })
      expect(errors).toEqual([
        cutText('resource.id'),
        cutText('resource.id'),
        cutText('scope'),
        cutText('scope'),
        cutText('resource.id'),
      ])
      if (config.mode === 'development') {
        const explained = engine.explain('u1', 'read', post('\uFEFFsecret')).catch(problemOf)
        expect(await explained).toEqual(cutText('resource.id'))
      }
      expect(await engine.getEffectiveRoles('u1', '\uFEFFacme').catch(problemOf)).toEqual(cutText('scope'))
    },
  )

  it('the evaluators that run without an engine throw', () => {
    const policy = policyDenying({})
    for (const [field, request] of [
      ['resource.id', { ...REQUEST, resource: { ...REQUEST.resource, id: '\uFEFFsecret' } }],
      ['scope', { ...REQUEST, scope: 'acme\u0000x' }],
      ['subject.id', { ...REQUEST, subject: { ...REQUEST.subject, id: '\uFFFEu1' } }],
    ] as const) {
      for (const evaluate of [
        () => iamEvaluate([policy], request),
        () => iamEvaluatePolicy(policy, request),
        () => iamEvaluatePolicyFast(policy, request),
      ]) {
        let error: unknown
        try {
          evaluate()
        } catch (err) {
          error = err
        }
        expect(problemOf(error)).toEqual(cutText(field))
      }
    }
  })

  // Every driver keeps a U+FEFF or U+FFFE past the start, so the text is a resource id like any other.
  it.each(ENGINES)('CONTROL: %s: U+FEFF past the start, U+FFFD and other text are taken', async (_mode, config) => {
    const { engine, errors } = build(config, [])
    for (const text of [
      'sec\uFEFFret',
      'secret\uFFFE',
      '\uFFFDsecret',
      '\uFEFEsecret',
      'd\u{1F986}ck',
      'secret\u0001',
    ]) {
      expect(await engine.can('u1', 'read', { attributes: {}, id: text, type: 'post' }, undefined, text)).toBe(true)
    }
    expect(errors).toEqual([])
  })
})

// SECURITY: 6.0.0 stored a grant in a scope cut in half, such as `org\uD83D`, on the memory, file and HTTP stores, and
// the memory and file adapters' own `assignRole` still take one. No request can name that scope, but the paths answered
// its holder differently: checks without a hook allowed what the other roles grant, while a hooked check and explain()
// refused every request. The subject is refused at the load, so every path denies alike until the grant is revoked.
describe('a subject holding a stored grant that is not well-formed text', () => {
  const editor = { id: 'editor', name: 'Editor', permissions: [{ action: 'update', resource: 'post' }] }
  const held = async (config: object, hooks: IamEngineTypes.IHooks = {}) => {
    const built = build(config, [], hooks)
    await built.adapter.saveRole(editor)
    await built.adapter.assignRole('u1', 'editor', 'org\uD83D')
    return built
  }
  const grantOf = (grant: string) => ({
    issues: [
      expect.stringMatching(
        new RegExp(
          `^the grant of ${grant.replace(/[\\]/g, '\\\\')} holds text that is not well-formed: .* Grant it again with well-formed text first, .* then revoke this one by its exact text$`,
        ),
      ),
    ],
    kind: 'request',
  })
  const refused = grantOf('"editor" in the scope "org\\ud83d"')
  const unchanged = (req: IamRequest.IAccessRequest) => req

  it.each(ENGINES)('%s: every path denies, with a hook or without, and says which grant', async (_mode, config) => {
    for (const hooks of [{}, { beforeEvaluate: unchanged }]) {
      const { engine, errors } = await held(config, hooks)
      const { resource } = REQUEST
      expect(await engine.can('u1', 'read', resource)).toBe(false)
      expect(allowedOf(await engine.check('u1', 'read', resource))).toBe(false)
      expect(await engine.permissions('u1', [{ action: 'read', resource: 'post' }])).toEqual({ 'read:post': false })
      expect(await engine.getEffectiveRoles('u1').catch(problemOf)).toEqual(refused)
      if (config.mode === 'development') {
        expect(await engine.explain('u1', 'read', resource).catch(problemOf)).toEqual(refused)
      }
      expect(errors).toEqual([refused, refused, refused])
    }
  })

  it.each(ENGINES)('%s: a revoke by the exact scope ends it', async (_mode, config) => {
    const { adapter, engine, errors } = await held(config)
    expect(await engine.can('u1', 'read', REQUEST.resource)).toBe(false)
    await engine.admin.revokeRole('u1', 'editor', 'org\uD83D')
    expect(await adapter.getSubjectScopedRoles('u1')).toEqual([])
    expect(await engine.can('u1', 'read', REQUEST.resource)).toBe(true)
    expect(errors).toEqual([refused])
  })

  // As an HTTP store answers for a grant 6.0.0 kept of a role whose id was cut in half, which no role defines now.
  it('an unscoped grant of a role id that is not well-formed is refused the same way', async () => {
    const { adapter, engine, errors } = build({ mode: 'production' }, [])
    vi.spyOn(adapter, 'getSubjectRoles').mockResolvedValue(['staff', 'gone\uDBFF'])
    expect(await engine.can('u1', 'read', REQUEST.resource)).toBe(false)
    expect(errors).toEqual([grantOf('"gone\\udbff"')])
  })

  it.each(ENGINES)('CONTROL: %s: a grant in a whole pair is held like any other', async (_mode, config) => {
    const { adapter, engine, errors } = build(config, [])
    await adapter.saveRole(editor)
    await adapter.assignRole('u1', 'editor', 'org\uD83D\uDE00')
    expect(await engine.can('u1', 'update', REQUEST.resource, undefined, 'org\uD83D\uDE00')).toBe(true)
    expect(await engine.can('u1', 'read', REQUEST.resource)).toBe(true)
    expect(errors).toEqual([])
  })
})

// A check with no resource is refused with a coded error and reported to `onMetrics` too. `emitMetrics` read
// `req.resource.type`, so it threw before `onMetrics` ran, and an error tracker wired there never heard of the check.
describe('a check with no resource', () => {
  it.each([
    ['missing', undefined],
    ['null', null],
    ['text', 'post'],
  ] as const)('is refused with a coded error and reported, %s', async (_name, resource) => {
    const errors: unknown[] = []
    const metrics: unknown[] = []
    const adapter = new IamMemoryAdapter({
      assignments: { u1: ['staff'] },
      policies: [policyDenying({})],
      roles: [{ id: 'staff', name: 'Staff', permissions: [] }],
    })
    const hooks: IamEngineTypes.IHooks = {
      onError: (err) => void errors.push(err),
      onMetrics: (m) => void metrics.push(m),
    }
    for (const mode of ['production', 'development'] as const) {
      const engine = new IamEngine({ adapter, hooks, mode })
      const request = { ...REQUEST, resource } as unknown as IamRequest.IAccessRequest
      const answer = await engine.authorize(request)
      expect(typeof answer === 'boolean' ? answer : answer.allowed).toBe(false)
      expect(await engine.can('u1', 'read', resource as never)).toBe(false)
    }
    expect(errors.length).toBe(4)
    expect(errors.map((err) => (err as IamError).code)).toEqual(Array(4).fill('IAM_VALIDATION_FAILED'))
    expect(metrics.length).toBe(4)
    for (const m of metrics) expect(m).toMatchObject({ allowed: false, resource: '' })
  })
})

// A request the engine cannot read is the caller's input, not an engine fault, so a development decision says so.
describe('a request the engine cannot read is denied as input', () => {
  const failureOf = (result: boolean | AccessControl.IDecision) =>
    typeof result === 'boolean' ? result : [result.allowed, result.failure]

  it('says why', async () => {
    const { engine } = build({ mode: 'development' }, [])
    const decision = (await engine.check(
      'u1',
      'read',
      REQUEST.resource,
      undefined,
      5 as never,
    )) as AccessControl.IDecision
    expect([decision.failure, decision.reason]).toEqual(['input', 'invalid request'])
  })

  it.each(FIELDS)('check() and authorize(), `%s`', async (_field, _denies, request) => {
    const { engine, errors } = build({ mode: 'development' }, [])
    const bad = request(5) as IamRequest.IAccessRequest
    expect(failureOf(await engine.authorize(bad))).toEqual([false, 'input'])
    if (_field !== 'subject.id') {
      expect(failureOf(await engine.check('u1', bad.action, bad.resource, undefined, bad.scope))).toEqual([
        false,
        'input',
      ])
    }
    expect(errors.length).toBeGreaterThan(0)
  })

  it('authorize(), roles that are no list', async () => {
    const { engine } = build({ mode: 'development' }, [])
    const bad = { ...REQUEST, subject: { ...REQUEST.subject, roles: 'staff' } } as unknown as IamRequest.IAccessRequest
    expect(failureOf(await engine.authorize(bad))).toEqual([false, 'input'])
  })

  it('permissions(), a check `beforeEvaluate` makes unreadable', async () => {
    const decisions: (string | undefined)[] = []
    const { engine } = build({ mode: 'development' }, [], {
      afterEvaluate: (_req, decision) => void decisions.push(decision.failure),
      beforeEvaluate: (req) => ({ ...req, action: 5 as unknown as string }),
    })
    expect(await engine.permissions('u1', [{ action: 'read', resource: 'post' }])).toEqual({ 'read:post': false })
    expect(decisions).toEqual(['input'])
  })

  it('CONTROL: a hook that throws is still an evaluation failure', async () => {
    const { engine } = build({ mode: 'development' }, [], {
      beforeEvaluate: () => {
        throw new Error('down')
      },
    })
    expect(failureOf(await engine.check('u1', 'read', REQUEST.resource))).toEqual([false, 'evaluation'])
  })
})

// The conditions read a resource's attributes from `resource.attributes`. A key put beside `type`, as a guard's
// getResource may return it, or a bag nested under `attributes`, as code copied from a getResourceAttributes returns
// it, read as absent, so a deny on it, a locked post, never fired, and nothing said so.
describe('a resource whose attributes the conditions cannot see', () => {
  const locked: AccessControl.IPolicy = policyDenying(is('resource.attributes.locked', 'yes'))

  function engineWarned(mode: 'development' | 'production') {
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ policies: [locked] }), mode })
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const lines = () => warn.mock.calls.map((args) => args.map(String).join(' '))
    return { engine, lines, restore: () => warn.mockRestore() }
  }

  it.each(['development', 'production'] as const)(
    'a key beside type is warned of, once per engine: %s',
    async (mode) => {
      const { engine, lines, restore } = engineWarned(mode)
      try {
        const beside = { attributes: {}, id: 'p1', locked: 'yes', type: 'post' }
        expect(await engine.can('u1', 'read', beside)).toBe(true)
        expect(await engine.can('u1', 'read', beside)).toBe(true)
        const said = lines().filter((line) => line.includes('outside its attributes'))
        expect(said).toHaveLength(1)
        expect(said[0]).toContain('the key locked')
      } finally {
        restore()
      }
    },
  )

  it.each(['development', 'production'] as const)(
    'a bag nested under attributes is warned of, once: %s',
    async (mode) => {
      const { engine, lines, restore } = engineWarned(mode)
      try {
        const nested = { attributes: { attributes: { locked: 'yes' } }, id: 'p1', type: 'post' }
        expect(
          await engine.authorize({
            action: 'read',
            resource: nested,
            subject: { attributes: {}, id: 'u1', roles: [] },
          }),
        ).toBeTruthy()
        await engine.can('u1', 'read', nested)
        expect(lines().filter((line) => line.includes('nested a level down'))).toHaveLength(1)
      } finally {
        restore()
      }
    },
  )

  it.each([
    ['can', false],
    ['check', false],
    ['authorize', false],
    ['can', true],
    ['check', true],
    ['authorize', true],
  ] as const)('a key beside type is warned of through %s, with a hook handed the request: %s', async (call, hooked) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({ policies: [locked] }),
        ...(hooked && { hooks: { afterEvaluate: () => {} } }),
        mode: 'production',
      })
      const beside = { attributes: {}, locked: 'yes', type: 'post' }
      const subject = { attributes: {}, id: 'u1', roles: [] }
      if (call === 'can') await engine.can('u1', 'read', beside)
      else if (call === 'check') await engine.check('u1', 'read', beside)
      else await engine.authorize({ action: 'read', resource: beside, subject })
      const said = warn.mock.calls
        .map((args) => String(args[0]))
        .filter((line) => line.includes('outside its attributes'))
      expect(said).toHaveLength(1)
    } finally {
      warn.mockRestore()
    }
  })

  it('reads no getter of the caller to say so', async () => {
    const { engine, restore } = engineWarned('production')
    try {
      let reads = 0
      const resource = {
        get attributes() {
          reads++
          return { locked: 'no' }
        },
        type: 'post',
      }
      await engine.can('u1', 'read', resource)
      expect(reads).toBe(1)
    } finally {
      restore()
    }
  })

  it('runs no getter of a bag of a class to say so', async () => {
    const { engine, lines, restore } = engineWarned('production')
    try {
      let reads = 0
      class Bag {
        constructor() {
          Object.defineProperty(this, 'attributes', {
            enumerable: true,
            get: () => {
              reads++
              return { locked: 'yes' }
            },
          })
        }
      }
      await engine.can('u1', 'read', { attributes: new Bag() as never, type: 'post' })
      expect(lines().filter((line) => line.includes('nested a level down'))).toEqual([])
      expect(reads).toBe(0)
    } finally {
      restore()
    }
  })

  it('CONTROL: a resource laid out as the conditions read it says nothing', async () => {
    const { engine, lines, restore } = engineWarned('production')
    try {
      expect(await engine.can('u1', 'read', { attributes: { locked: 'yes' }, id: 'p1', type: 'post' })).toBe(false)
      expect(await engine.can('u1', 'read', { attributes: { attributes: 'x', locked: 'no' }, type: 'post' })).toBe(true)
      expect(lines()).toEqual([])
    } finally {
      restore()
    }
  })
})
