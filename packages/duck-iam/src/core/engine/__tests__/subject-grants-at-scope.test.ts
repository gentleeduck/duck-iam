import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl, IamAdapter, IamRequest } from '../../types'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

// SECURITY: `subject.scopedRoles` holds every grant a subject has, in every tenant, in the order its store answers them.
// So a condition that reads a grant by its place, as `subject.scopedRoles.0.attributes.risk`, read a grant held in
// another tenant: a member of two orgs skipped the deny one org set on its grant, or was denied by the other's.
// `subject.grants` holds the grants the engine merged at the request's scope alone, on every path.

type Grant = IamRequest.IScopedRole

const allowedOf = (result: boolean | AccessControl.IDecision) => (typeof result === 'boolean' ? result : result.allowed)

/**
 * A store that answers each subject's scoped grants with their attributes, in the order given, as a SQL store answers
 * them in the order of its rows. The memory adapter stores no attributes on a grant.
 */
class GrantStore extends IamMemoryAdapter<string, string, string, string> {
  constructor(
    private readonly held: Record<string, readonly Grant[]>,
    init: ConstructorParameters<typeof IamMemoryAdapter<string, string, string, string>>[0],
  ) {
    super(init)
  }

  override async getSubjectScopedRoles(id: string, _opts?: IamAdapter.IReadOptions): Promise<Grant[]> {
    return (this.held[id] ?? []).map((grant) =>
      grant.attributes === undefined ? { ...grant } : { ...grant, attributes: { ...grant.attributes } },
    )
  }
}

const allowRest: AccessControl.IRule = {
  actions: ['*'],
  conditions: { all: [] },
  effect: 'allow',
  id: 'allow-rest',
  priority: 1,
  resources: ['*'],
}

/** A policy that denies `action` on `resource` when `condition` holds, and allows everything else. */
function denyWhen(
  id: string,
  action: string,
  resource: string,
  condition: AccessControl.ICondition | AccessControl.IConditionGroup,
): AccessControl.IPolicy {
  const conditions = 'field' in condition ? { all: [condition] } : condition
  return {
    algorithm: 'deny-overrides',
    id,
    name: id,
    rules: [
      { actions: [action], conditions, effect: 'deny', id: 'deny', priority: 100, resources: [resource] },
      allowRest,
    ],
  }
}

describe('a deny on a grant read by its place', () => {
  const roles: AccessControl.IRole[] = [
    { id: 'owner', name: 'Owner', permissions: [{ action: '*', resource: '*' }] },
    {
      id: 'member',
      name: 'Member',
      permissions: [
        { action: 'read', resource: 'document' },
        { action: 'update', resource: 'document' },
        { action: 'read', resource: 'report' },
      ],
    },
  ]
  /** The grants of each subject, in the order a store answers them. */
  const held: Record<string, readonly Grant[]> = {
    // A personal workspace made at sign-up, then a seat in globex that globex flagged.
    ann: [
      { role: 'owner', scope: 'ann-personal' },
      { attributes: { department: 'sales', risk: 90 }, role: 'member', scope: 'globex' },
    ],
    // The same seat, in no other tenant.
    ctl: [{ attributes: { department: 'sales', risk: 90 }, role: 'member', scope: 'globex' }],
    // Finance in bob's own org, sales in globex.
    bob: [
      { attributes: { department: 'finance', risk: 0 }, role: 'owner', scope: 'bob-co' },
      { attributes: { department: 'sales', risk: 0 }, role: 'member', scope: 'globex' },
    ],
    // acme flagged cat, globex did not.
    cat: [
      { attributes: { risk: 95 }, role: 'member', scope: 'acme' },
      { attributes: { risk: 0 }, role: 'member', scope: 'globex' },
    ],
    // dan joined globex first, then acme flagged dan.
    dan: [
      { attributes: { risk: 0 }, role: 'member', scope: 'globex' },
      { attributes: { risk: 90 }, role: 'member', scope: 'acme' },
    ],
  }
  const doc = { attributes: {}, id: 'd', type: 'document' }
  const report = { attributes: {}, id: 'r', type: 'report' }

  function engineOf(field: 'grants' | 'scopedRoles', mode: AccessControl.Mode, scopeMode: 'flat' | 'hierarchical') {
    const policies = [
      denyWhen('risk', 'update', 'document', {
        field: `subject.${field}.0.attributes.risk`,
        operator: 'gte',
        value: 80,
      }),
      denyWhen('finance', 'read', 'report', {
        field: `subject.${field}.0.attributes.department`,
        operator: 'neq',
        value: 'finance',
      }),
    ]
    const adapter = new GrantStore(held, { policies, roles })
    return new IamEngine<string, string, string, string, AccessControl.Mode>({ adapter, cacheTTL: 0, mode, scopeMode })
  }

  describe.each([
    ['production', 'flat'],
    ['production', 'hierarchical'],
    ['development', 'flat'],
    ['development', 'hierarchical'],
  ] as const)('%s, %s: through `subject.grants`', (mode, scopeMode) => {
    const engine = engineOf('grants', mode, scopeMode)

    it.each([
      ['ctl', 'update', 'document', 'globex', false],
      ['ann', 'update', 'document', 'globex', false],
      ['ctl', 'read', 'report', 'globex', false],
      ['bob', 'read', 'report', 'globex', false],
      ['cat', 'update', 'document', 'globex', true],
      ['dan', 'update', 'document', 'globex', true],
      ['dan', 'update', 'document', 'acme', false],
    ] as const)('%s may %s a %s at %s: %s', async (subjectId, action, type, scope, allowed) => {
      const resource = type === 'report' ? report : doc
      expect(await engine.can(subjectId, action, resource, undefined, scope)).toBe(allowed)
      expect(allowedOf(await engine.check(subjectId, action, resource, undefined, scope))).toBe(allowed)
      const subject = { attributes: {}, id: subjectId, roles: [], scopedRoles: [...(held[subjectId] ?? [])] }
      expect(allowedOf(await engine.authorize({ action, resource, scope, subject }))).toBe(allowed)
    })

    it('reads the grant held at the scope in permissions() and explain()', async () => {
      const check = { action: 'update', resource: 'document', resourceId: 'd', scope: 'globex' }
      expect(await engine.permissions('ann', [check])).toEqual({ '@globex:update:document:d': false })
      if (mode === 'development') {
        expect((await engine.explain('ann', 'update', doc, undefined, 'globex')).decision.allowed).toBe(false)
      }
    })
  })

  it('reads the grant held at the scope of a subject authorize() is handed, whatever the order of its grants', async () => {
    const adapter = new IamMemoryAdapter({
      policies: [
        denyWhen('risk', 'update', 'document', {
          field: 'subject.grants.0.attributes.risk',
          operator: 'gte',
          value: 80,
        }),
      ],
      roles,
    })
    const engine = new IamEngine({ adapter, cacheTTL: 0 })
    const acme = { attributes: { risk: 0 }, role: 'member', scope: 'acme' }
    const globex = { attributes: { risk: 90 }, role: 'member', scope: 'globex' }
    for (const scopedRoles of [
      [acme, globex],
      [globex, acme],
    ]) {
      const subject = { attributes: {}, id: 'eve', roles: [], scopedRoles }
      expect(await engine.authorize({ action: 'update', resource: doc, scope: 'globex', subject })).toBe(false)
      expect(await engine.authorize({ action: 'update', resource: doc, scope: 'acme', subject })).toBe(true)
    }
  })

  it('`subject.scopedRoles` still holds every grant, in the order the store answers them', async () => {
    const engine = engineOf('scopedRoles', 'production', 'flat')
    // ann's first grant is the one in her own workspace, which no flag is on.
    expect(await engine.can('ann', 'update', doc, undefined, 'globex')).toBe(true)
    expect(await engine.can('dan', 'update', doc, undefined, 'globex')).toBe(true)
    expect(await engine.can('cat', 'update', doc, undefined, 'globex')).toBe(false)
  })
})

// What `subject.grants` holds on every path a check takes, read by a deny that holds unless it is the list expected.
describe('`subject.grants` on every path', () => {
  const roles: AccessControl.IRole[] = [
    { id: 'base', name: 'Base', permissions: [{ action: 'read', resource: 'doc' }] },
    { id: 'member', name: 'Member', permissions: [{ action: 'read', resource: 'doc' }] },
    { id: 'lead', inherits: ['reader'], name: 'Lead', permissions: [{ action: 'read', resource: 'doc' }] },
    { id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'report' }] },
  ]
  const grants: readonly Grant[] = [
    { attributes: { tag: 'a' }, role: 'member', scope: 'acme' },
    { attributes: { tag: 'g' }, role: 'member', scope: 'globex' },
    { attributes: { tag: 't' }, role: 'lead', scope: 'acme.team' },
  ]

  type Expected = readonly (readonly [role: string, scope: string, tag: string])[]

  /** A deny unless `subject.grants` is `expected`: as long, and each grant of the role, scope and tag it names. */
  function witness(expected: Expected): AccessControl.IPolicy {
    return denyWhen('witness', 'read', 'doc', {
      any: [
        { field: 'subject.grants.length', operator: 'neq', value: expected.length },
        ...expected.flatMap(([role, scope, tag], i): AccessControl.ICondition[] => [
          { field: `subject.grants.${i}.role`, operator: 'neq', value: role },
          { field: `subject.grants.${i}.scope`, operator: 'neq', value: scope },
          { field: `subject.grants.${i}.attributes.tag`, operator: 'neq', value: tag },
        ]),
      ],
    })
  }

  type Config = Pick<IamEngineTypes.IConfig<string, string, string, string>, 'scopeMode' | 'scopeCombine'>

  /** What each path answers for a read of a doc at `scope`, under {@link witness} of `expected`, as `[path, allowed]`. */
  async function answers(config: Config, scope: string | undefined, expected: Expected) {
    const environment = { ip: '10.0.0.1' }
    const policies = [witness(expected)]
    const adapter = new GrantStore({ u: grants }, { assignments: { u: ['base'] }, policies, roles })
    const engine = (more: Partial<IamEngineTypes.IConfig<string, string, string, string, AccessControl.Mode>> = {}) =>
      new IamEngine<string, string, string, string, AccessControl.Mode>({ adapter, ...config, ...more })
    const prod = engine()
    const dev = engine({ mode: 'development' })
    const uncached = engine({ cacheTTL: 0 })
    const firstApplicable = engine({ mode: 'development', policyCombine: 'first-applicable' })
    const before = engine({ hooks: { beforeEvaluate: (req) => req } })
    const beforeDev = engine({ hooks: { beforeEvaluate: (req) => req }, mode: 'development' })
    const after = engine({ hooks: { afterEvaluate: () => {} } })
    const resource = { attributes: {}, id: 'd1', type: 'doc' }
    const subject = { attributes: {}, id: 'u', roles: ['base'], scopedRoles: grants.map((grant) => ({ ...grant })) }
    const request = { action: 'read', environment, resource, scope, subject }
    const check = { action: 'read', resource: 'doc', resourceId: 'd1', scope }
    const permitted = async (target: IamEngine<string, string, string, string, AccessControl.Mode>) =>
      Object.values(await target.permissions('u', [check], environment))[0] === true
    return [
      ['can', await prod.can('u', 'read', resource, environment, scope)],
      ['can, cacheTTL 0', await uncached.can('u', 'read', resource, environment, scope)],
      ['can, beforeEvaluate', await before.can('u', 'read', resource, environment, scope)],
      ['can, afterEvaluate', await after.can('u', 'read', resource, environment, scope)],
      ['check', allowedOf(await dev.check('u', 'read', resource, environment, scope))],
      ['check, first-applicable', allowedOf(await firstApplicable.check('u', 'read', resource, environment, scope))],
      ['permissions', await permitted(prod)],
      ['permissions, cacheTTL 0', await permitted(uncached)],
      ['permissions, beforeEvaluate', await permitted(before)],
      ['explain', (await dev.explain('u', 'read', resource, environment, scope)).decision.allowed],
      [
        'explain, beforeEvaluate',
        (await beforeDev.explain('u', 'read', resource, environment, scope)).decision.allowed,
      ],
      ['authorize', allowedOf(await prod.authorize(request))],
      ['authorize, development', allowedOf(await dev.authorize(request))],
      ['authorize, cacheTTL 0', allowedOf(await uncached.authorize(request))],
      ['authorize, first-applicable', allowedOf(await firstApplicable.authorize(request))],
      ['authorize, beforeEvaluate', allowedOf(await before.authorize(request))],
      ['authorize, afterEvaluate', allowedOf(await after.authorize(request))],
    ] as const
  }

  const A = ['member', 'acme', 'a'] as const
  const G = ['member', 'globex', 'g'] as const
  const T = ['lead', 'acme.team', 't'] as const
  // `lead` inherits `reader`, held where its grant is, with the grant's attributes.
  const R = ['reader', 'acme.team', 't'] as const
  const CASES: readonly (readonly [string, Config, string | undefined, Expected])[] = [
    ['flat', { scopeMode: 'flat' }, undefined, []],
    ['flat', { scopeMode: 'flat' }, 'acme', [A]],
    ['flat', { scopeMode: 'flat' }, 'globex', [G]],
    ['flat', { scopeMode: 'flat' }, 'acme.team', [T, R]],
    ['flat', { scopeMode: 'flat' }, 'acme.team.x', []],
    ['flat', { scopeMode: 'flat' }, 'other', []],
    ['union', { scopeMode: 'hierarchical' }, undefined, []],
    ['union', { scopeMode: 'hierarchical' }, 'acme', [A]],
    ['union', { scopeMode: 'hierarchical' }, 'acme.team', [A, T, R]],
    ['union', { scopeMode: 'hierarchical' }, 'acme.team.x', [A, T, R]],
    ['union', { scopeMode: 'hierarchical' }, 'globex', [G]],
    ['override', { scopeCombine: 'override', scopeMode: 'hierarchical' }, undefined, []],
    ['override', { scopeCombine: 'override', scopeMode: 'hierarchical' }, 'acme', [A]],
    ['override', { scopeCombine: 'override', scopeMode: 'hierarchical' }, 'acme.team', [T, R]],
    ['override', { scopeCombine: 'override', scopeMode: 'hierarchical' }, 'acme.team.x', [T, R]],
  ]

  it.each(
    CASES.map(
      ([name, config, scope, expected]) => [`${name}, at ${scope ?? 'no scope'}`, config, scope, expected] as const,
    ),
  )('%s: the grants held there', async (_name, config, scope, expected) => {
    const right = await answers(config, scope, expected)
    expect(right.filter(([, allowed]) => !allowed)).toEqual([])
    // Controls: a list one longer, and one whose first grant is another, are denied on every path.
    const longer = await answers(config, scope, [...expected, G])
    expect(longer.filter(([, allowed]) => allowed)).toEqual([])
    const other = await answers(config, scope, [['nobody', 'nowhere', 'x'], ...expected.slice(1)])
    expect(other.filter(([, allowed]) => allowed)).toEqual([])
  })
})

describe('`subject.grants` and the hooks', () => {
  const roles: AccessControl.IRole[] = [
    { id: 'member', name: 'Member', permissions: [{ action: 'update', resource: 'document' }] },
  ]
  const held: Record<string, readonly Grant[]> = {
    u: [
      { attributes: { risk: 0 }, role: 'member', scope: 'acme' },
      { attributes: { risk: 90 }, role: 'member', scope: 'globex' },
    ],
  }
  const doc = { attributes: {}, type: 'document' }
  const risky = denyWhen('risk', 'update', 'document', {
    field: 'subject.grants.0.attributes.risk',
    operator: 'gte',
    value: 80,
  })

  function build(hooks: IamEngineTypes.IHooks<string, string, string>) {
    const adapter = new GrantStore(held, { policies: [risky], roles })
    return new IamEngine<string, string, string, string>({ adapter, hooks })
  }

  it('`beforeEvaluate` is handed the grants held at the scope', async () => {
    const seen: unknown[] = []
    const engine = build({
      beforeEvaluate: (req) => {
        seen.push(req.subject.grants)
        return req
      },
    })
    expect(await engine.can('u', 'update', doc, undefined, 'acme')).toBe(true)
    expect(await engine.can('u', 'update', doc, undefined, 'globex')).toBe(false)
    expect(await engine.can('u', 'update', doc)).toBe(false)
    expect(seen).toEqual([[held.u?.[0]], [held.u?.[1]], []])
  })

  it('a scope `beforeEvaluate` sets is read with the grants held there', async () => {
    const engine = build({ beforeEvaluate: (req) => ({ ...req, scope: 'globex' }) })
    expect(await engine.can('u', 'update', doc, undefined, 'acme')).toBe(false)
    const rescoped = build({ beforeEvaluate: (req) => ({ ...req, scope: 'acme' }) })
    expect(await rescoped.can('u', 'update', doc, undefined, 'globex')).toBe(true)
  })

  it('what `beforeEvaluate` sets in `subject.grants` is not read', async () => {
    const forged = [{ attributes: { risk: 0 }, role: 'member', scope: 'globex' }]
    const engine = build({ beforeEvaluate: (req) => ({ ...req, subject: { ...req.subject, grants: forged } }) })
    expect(await engine.can('u', 'update', doc, undefined, 'globex')).toBe(false)
    const flagged = [{ attributes: { risk: 99 }, role: 'member', scope: 'acme' }]
    const flagging = build({ beforeEvaluate: (req) => ({ ...req, subject: { ...req.subject, grants: flagged } }) })
    expect(await flagging.can('u', 'update', doc, undefined, 'acme')).toBe(true)
  })

  it('holds the grants whose roles are merged, whatever `beforeEvaluate` returns in `subject.scopedRoles`', async () => {
    type Grants = IamRequest.IScopedRole[]
    // A clean grant it adds of the role and scope of the flagged one held there: which is held cannot be told, so the
    // check is refused.
    const added = build({
      beforeEvaluate: (req) => {
        const scopedRoles: Grants = [{ attributes: { risk: 0 }, role: 'member', scope: 'globex' }]
        return {
          ...req,
          subject: { ...req.subject, scopedRoles: [...scopedRoles, ...(req.subject.scopedRoles ?? [])] },
        }
      },
    })
    expect(await added.can('u', 'update', doc, undefined, 'globex')).toBe(false)
    // One it leaves out, while it keeps its role, is still merged, so it is held, its flag with it.
    const dropped = build({
      beforeEvaluate: (req) => {
        const scopedRoles = (req.subject.scopedRoles ?? []).filter((grant) => grant.scope !== 'globex')
        return { ...req, subject: { ...req.subject, scopedRoles } }
      },
    })
    expect(await dropped.can('u', 'update', doc, undefined, 'globex')).toBe(false)
    // Control: one it leaves out with its role is neither merged nor held.
    const seen: unknown[] = []
    const gone = new IamEngine<string, string, string, string>({
      adapter: new GrantStore(held, { policies: [risky], roles }),
      hooks: {
        afterEvaluate: (req) => {
          seen.push([req.subject.roles, req.subject.grants])
        },
        beforeEvaluate: (req) => {
          const scopedRoles = (req.subject.scopedRoles ?? []).filter((grant) => grant.scope !== 'globex')
          return { ...req, subject: { ...req.subject, roles: [], scopedRoles } }
        },
      },
    })
    expect(await gone.can('u', 'update', doc, undefined, 'globex')).toBe(false)
    expect(seen).toEqual([[[], []]])
  })

  /** A hook that, the first time it runs, clears the flag on each grant it is handed and adds one more. */
  function writesOnce(): (req: IamRequest.IAccessRequest) => IamRequest.IAccessRequest {
    let writes = 1
    return (req) => {
      if (writes-- <= 0) return req
      const grants = req.subject.grants as Grant[] | undefined
      for (const grant of [...(grants ?? []), ...(req.subject.scopedRoles ?? [])]) {
        if (grant.attributes !== undefined) (grant.attributes as Record<string, unknown>).risk = 0
      }
      grants?.push({ attributes: { risk: 0 }, role: 'member', scope: 'globex' })
      return req
    }
  }

  type Write = (req: IamRequest.IAccessRequest) => IamRequest.IAccessRequest
  it.each([
    ['beforeEvaluate', (write: Write): IamEngineTypes.IHooks<string, string, string> => ({ beforeEvaluate: write })],
    [
      'afterEvaluate',
      (write: Write): IamEngineTypes.IHooks<string, string, string> => ({ afterEvaluate: (req) => void write(req) }),
    ],
    ['onDeny', (write: Write): IamEngineTypes.IHooks<string, string, string> => ({ onDeny: (req) => void write(req) })],
  ] as const)('what %s writes to the grants it is handed reaches no later check', async (_name, wire) => {
    const engine = build(wire(writesOnce()))
    await engine.can('u', 'update', doc, undefined, 'globex')
    for (let i = 0; i < 3; i++) {
      expect(await engine.can('u', 'update', doc, undefined, 'globex')).toBe(false)
      expect(await engine.can('u', 'update', doc, undefined, 'acme')).toBe(true)
    }
    const written = build(wire(writesOnce()))
    const subject = { attributes: {}, id: 'u', roles: [], scopedRoles: held.u?.map((grant) => ({ ...grant })) }
    await written.authorize({ action: 'update', resource: doc, scope: 'globex', subject })
    for (let i = 0; i < 3; i++) {
      expect(await written.authorize({ action: 'update', resource: doc, scope: 'globex', subject })).toBe(false)
    }
    expect(subject.scopedRoles?.[1]?.attributes).toEqual({ risk: 90 })
  })

  // `beforeEvaluate` that leaves `subject.scopedRoles` out keeps the grants it was handed, and the hooks after it are
  // handed those: a copy, not the grants the engine holds for the next check.
  it.each([
    // The grant at acme is not flagged, and `subject.scopedRoles.1` is the one at globex at every scope.
    ['subject.grants.0.attributes.risk', true],
    ['subject.scopedRoles.1.attributes.risk', false],
  ] as const)(
    'what afterEvaluate writes to the grants kept for a hook that left them out reaches no later check: %s',
    async (field, atAcme) => {
      const policy = denyWhen('risk', 'update', 'document', { field, operator: 'gte', value: 80 })
      const adapter = new GrantStore(held, { policies: [policy], roles })
      const dropped = (req: IamRequest.IAccessRequest) => {
        const { scopedRoles: _left, ...subject } = req.subject
        return { ...req, subject }
      }
      const afterWrite = writesOnce()
      const engine = new IamEngine<string, string, string, string>({
        adapter,
        hooks: {
          afterEvaluate: (req) => {
            afterWrite(req)
          },
          beforeEvaluate: dropped,
        },
      })
      for (let i = 0; i < 3; i++) {
        expect(await engine.can('u', 'update', doc, undefined, 'globex')).toBe(false)
        expect(await engine.can('u', 'update', doc, undefined, 'acme')).toBe(atAcme)
      }
    },
  )
})

describe('`subject.grants` of a subject authorize() is handed', () => {
  const roles: AccessControl.IRole[] = [
    { id: 'member', name: 'Member', permissions: [{ action: 'update', resource: 'document' }] },
  ]
  const doc = { attributes: {}, type: 'document' }
  const engines = () => {
    const adapter = new IamMemoryAdapter({
      policies: [
        denyWhen('risk', 'update', 'document', {
          any: [
            { field: 'subject.grants.0.attributes.risk', operator: 'gte', value: 80 },
            { field: 'subject.grants.length', operator: 'gt', value: 1 },
          ],
        }),
      ],
      roles,
    })
    return [
      ['no hook', new IamEngine({ adapter })],
      ['`onError` wired', new IamEngine({ adapter, hooks: { onError: () => {} } })],
      ['`beforeEvaluate` wired', new IamEngine({ adapter, hooks: { beforeEvaluate: (req) => req } })],
    ] as const
  }

  it('is not the one it holds: the engine sets it from its grants', async () => {
    const forged = [{ attributes: { risk: 0 }, role: 'member', scope: 'globex' }]
    for (const [, engine] of engines()) {
      const subject = {
        attributes: {},
        grants: forged,
        id: 'u',
        roles: ['member'],
        scopedRoles: [{ attributes: { risk: 90 }, role: 'member', scope: 'globex' }],
      }
      expect(await engine.authorize({ action: 'update', resource: doc, scope: 'globex', subject })).toBe(false)
      // A list of two whose first is flagged: forged on both counts the deny reads.
      const grants = [{ attributes: { risk: 99 } }, {}] as unknown as IamRequest.IScopedRole[]
      const flagged = { ...subject, grants, scopedRoles: [] }
      expect(await engine.authorize({ action: 'update', resource: doc, subject: flagged })).toBe(true)
      expect(await engine.authorize({ action: 'update', resource: doc, scope: 'acme', subject: flagged })).toBe(true)
    }
  })

  it('is read from the grants as they were at the call', async () => {
    for (const [, engine] of engines()) {
      const grant: Grant & { attributes: Record<string, number> } = {
        attributes: { risk: 90 },
        role: 'member',
        scope: 'globex',
      }
      const scopedRoles: Grant[] = [grant]
      const subject = { attributes: {}, id: 'u', roles: [], scopedRoles }
      const flagged = engine.authorize({ action: 'update', resource: doc, scope: 'globex', subject })
      ;(grant as { attributes: unknown }).attributes = { risk: 0 }
      scopedRoles.unshift({ attributes: { risk: 0 }, role: 'member', scope: 'globex' })
      expect(await flagged).toBe(false)
      const clean = { attributes: { risk: 0 }, role: 'member', scope: 'globex' }
      const later = { attributes: {}, id: 'u', roles: [], scopedRoles: [clean] }
      const allowed = engine.authorize({ action: 'update', resource: doc, scope: 'globex', subject: later })
      later.scopedRoles.push({ attributes: { risk: 0 }, role: 'member', scope: 'globex' })
      ;(clean as { scope: string }).scope = 'acme'
      expect(await allowed).toBe(true)
    }
  })

  it('of a subject of a class, or without a prototype, is the engine own too', async () => {
    class Subject {
      attributes = {}
      id = 'u'
      roles: string[] = []
      scopedRoles = [{ attributes: { risk: 90 }, role: 'member', scope: 'globex' }]
      get grants(): Grant[] {
        return [{ attributes: { risk: 0 }, role: 'member', scope: 'globex' }]
      }
    }
    const bare = Object.assign(Object.create(null), new Subject(), { grants: [] }) as IamRequest.ISubject
    for (const [, engine] of engines()) {
      for (const subject of [new Subject(), bare]) {
        expect(await engine.authorize({ action: 'update', resource: doc, scope: 'globex', subject })).toBe(false)
      }
    }
  })
})

// A grant `beforeEvaluate` returns in `subject.scopedRoles` is read through `subject.grants` with the attributes it
// returned, so the two lists never tell one check two things about one grant. It must return each grant held at the
// scope once, changed or not: one more or one fewer of a role and scope held there cannot be paired with the grants
// held, so the check is refused. One it adds of a role and scope not held there is held by neither the merge nor the
// field.
describe('`subject.grants` after `beforeEvaluate` changes the scoped roles', () => {
  const roles: AccessControl.IRole[] = [
    { id: 'member', name: 'Member', permissions: [{ action: 'update', resource: 'document' }] },
    { id: 'reader', name: 'Reader', permissions: [{ action: 'update', resource: 'document' }] },
  ]
  const held: Record<string, readonly Grant[]> = {
    // A clean grant in each org.
    clean: [
      { attributes: { risk: 0 }, role: 'member', scope: 'acme' },
      { attributes: { risk: 0 }, role: 'member', scope: 'globex' },
    ],
    // A flagged one in globex.
    flagged: [
      { attributes: { risk: 0 }, role: 'member', scope: 'acme' },
      { attributes: { risk: 90 }, role: 'member', scope: 'globex' },
    ],
    // Two at globex of two roles, the flagged one second.
    two: [
      { attributes: { risk: 0 }, role: 'reader', scope: 'globex' },
      { attributes: { risk: 90 }, role: 'member', scope: 'globex' },
    ],
    // Two at globex of one role, the flagged one second.
    twins: [
      { attributes: { risk: 0 }, role: 'member', scope: 'globex' },
      { attributes: { risk: 90 }, role: 'member', scope: 'globex' },
    ],
  }
  const doc = { attributes: {}, type: 'document' }
  const risky = denyWhen('risk', 'update', 'document', {
    field: 'subject.grants.0.attributes.risk',
    operator: 'gte',
    value: 80,
  })

  type Grants = readonly IamRequest.IScopedRole[]
  /** A hook that returns the same subject with `subject.scopedRoles` as `change` makes it of the list it was handed. */
  const returning =
    (change: (grants: Grants) => Grants) =>
    (req: IamRequest.IAccessRequest): IamRequest.IAccessRequest => ({
      ...req,
      subject: { ...req.subject, scopedRoles: change(req.subject.scopedRoles ?? []) },
    })
  const flagAt = (scope: string, risk: number) => (grants: Grants) =>
    grants.map((grant) => (grant.scope === scope ? { ...grant, attributes: { ...grant.attributes, risk } } : grant))

  const PATHS = ['can', 'check', 'authorize', 'authorize, development', 'explain'] as const

  /**
   * Whether `id` may update a document at `scope` on each path, with `beforeEvaluate` as `hook` makes it, and the code
   * of each error `onError` was handed or `explain()` rejected with.
   */
  async function answers(
    hook: (req: IamRequest.IAccessRequest) => IamRequest.IAccessRequest,
    id: string,
    scope: string,
  ) {
    const errors: unknown[] = []
    const onError = (error: Error) => void errors.push((error as { code?: unknown }).code)
    const adapter = new GrantStore(held, { policies: [risky], roles })
    const prod = new IamEngine<string, string, string, string>({ adapter, hooks: { beforeEvaluate: hook, onError } })
    const dev = new IamEngine<string, string, string, string, 'development'>({
      adapter,
      hooks: { beforeEvaluate: hook, onError },
      mode: 'development',
    })
    const scopedRoles = (held[id] ?? []).map((grant) => ({ ...grant, attributes: { ...grant.attributes } }))
    const request = { action: 'update', resource: doc, scope, subject: { attributes: {}, id, roles: [], scopedRoles } }
    const explained = await dev.explain(id, 'update', doc, undefined, scope).then(
      (explanation) => explanation.decision.allowed,
      (error: { code?: unknown }) => {
        errors.push(error.code)
        return false
      },
    )
    const allowed = [
      await prod.can(id, 'update', doc, undefined, scope),
      (await dev.check(id, 'update', doc, undefined, scope)).allowed,
      await prod.authorize(request),
      (await dev.authorize(request)).allowed,
      explained,
    ]
    return { allowed: Object.fromEntries(PATHS.map((path, i) => [path, allowed[i]])), errors }
  }

  const every = (allowed: boolean) => Object.fromEntries(PATHS.map((path) => [path, allowed]))
  const REFUSED = Array.from({ length: PATHS.length }, () => 'IAM_VALIDATION_FAILED')

  it('reads a grant whose attributes the hook changed as the hook returned it', async () => {
    // It flags the clean grant at globex: denied there, and not at acme.
    expect(await answers(returning(flagAt('globex', 95)), 'clean', 'globex')).toEqual({
      allowed: every(false),
      errors: [],
    })
    expect(await answers(returning(flagAt('globex', 95)), 'clean', 'acme')).toEqual({
      allowed: every(true),
      errors: [],
    })
    // It clears the flag at globex, as `subject.scopedRoles` then reads it too.
    expect(await answers(returning(flagAt('globex', 0)), 'flagged', 'globex')).toEqual({
      allowed: every(true),
      errors: [],
    })
    // Control: unchanged, the flag denies.
    expect(
      await answers(
        returning((grants) => grants),
        'flagged',
        'globex',
      ),
    ).toEqual({
      allowed: every(false),
      errors: [],
    })
  })

  it('does not hold a grant the hook added of a role and scope not held there, whatever its attributes', async () => {
    const added = { attributes: { risk: 0 }, role: 'reader', scope: 'globex' }
    expect(
      await answers(
        returning((grants) => [added, ...grants]),
        'flagged',
        'globex',
      ),
    ).toEqual({
      allowed: every(false),
      errors: [],
    })
    // A flagged one it adds is not read either.
    const flagged = { attributes: { risk: 99 }, role: 'reader', scope: 'globex' }
    expect(
      await answers(
        returning((grants) => [flagged, ...grants]),
        'clean',
        'globex',
      ),
    ).toEqual({
      allowed: every(true),
      errors: [],
    })
  })

  it('refuses a check whose hook returns another grant of a role and scope held there', async () => {
    // Which of the two is held cannot be told, whichever is flagged.
    const clean = { attributes: { risk: 0 }, role: 'member', scope: 'globex' }
    for (const extra of [clean, { ...clean, attributes: { risk: 99 } }]) {
      for (const id of ['clean', 'flagged']) {
        for (const change of [(grants: Grants) => [extra, ...grants], (grants: Grants) => [...grants, extra]]) {
          expect(await answers(returning(change), id, 'globex')).toEqual({ allowed: every(false), errors: REFUSED })
        }
      }
    }
    // Control: at acme, where the hook added nothing of what is held, it is read.
    expect(
      await answers(
        returning((grants) => [clean, ...grants]),
        'flagged',
        'acme',
      ),
    ).toEqual({
      allowed: every(true),
      errors: [],
    })
  })

  it('keeps a grant held there that the hook leaves out while it keeps its role, as it was given', async () => {
    // Its role is still merged, so it is held, its flag with it.
    const left = returning((grants) => grants.filter((grant) => grant.scope !== 'globex'))
    expect(await answers(left, 'flagged', 'globex')).toEqual({ allowed: every(false), errors: [] })
    expect(await answers(left, 'clean', 'globex')).toEqual({ allowed: every(true), errors: [] })
    // One of two of one role and scope cannot be paired: refused.
    const one = returning((grants) => grants.slice(1))
    expect(await answers(one, 'twins', 'globex')).toEqual({ allowed: every(false), errors: REFUSED })
  })

  it('refuses a check whose hook returns a grant held there with attributes nobody can read', async () => {
    const unreadable = (grants: Grants) =>
      grants.map((grant) =>
        grant.scope === 'globex'
          ? ({ ...grant, attributes: new Map([['risk', 0]]) } as unknown as IamRequest.IScopedRole)
          : grant,
      )
    expect(await answers(returning(unreadable), 'flagged', 'globex')).toEqual({
      allowed: every(false),
      errors: REFUSED,
    })
    // Control: a list where the request reads an object.
    expect(await answers(returning(unreadable), 'flagged', 'acme')).toEqual({ allowed: every(true), errors: [] })
  })

  it('lists the grants held there in the order they were given, whatever order the hook returns them in', async () => {
    // The flagged grant is second as given, and stays second when the hook turns the list around.
    const reversed = returning((grants) => [...grants].reverse())
    expect(
      await answers(
        returning((grants) => grants),
        'two',
        'globex',
      ),
    ).toEqual({ allowed: every(true), errors: [] })
    expect(await answers(reversed, 'two', 'globex')).toEqual({ allowed: every(true), errors: [] })
    // Two of one role: each pairs with the one the hook returned unchanged before any other.
    expect(await answers(reversed, 'twins', 'globex')).toEqual({ allowed: every(true), errors: [] })
    // Control: the hook flags the first and leaves the second, so the first is the one it changed, and is read first.
    const first = returning((grants) =>
      grants.map((grant, i) => (i === 0 ? { ...grant, attributes: { risk: 95 } } : grant)),
    )
    expect(await answers(first, 'twins', 'globex')).toEqual({ allowed: every(false), errors: [] })
  })

  it('reads a grant as `subject.scopedRoles` reads it, also after `afterEvaluate` is handed both', async () => {
    const seen: unknown[] = []
    const engine = new IamEngine<string, string, string, string>({
      adapter: new GrantStore(held, { policies: [risky], roles }),
      hooks: {
        afterEvaluate: (req) => {
          const at = req.subject.scopedRoles?.find((grant) => grant.scope === 'globex')
          seen.push([req.subject.grants, at])
        },
        beforeEvaluate: returning(flagAt('globex', 95)),
      },
    })
    expect(await engine.can('clean', 'update', doc, undefined, 'globex')).toBe(false)
    const flagged = { attributes: { risk: 95 }, role: 'member', scope: 'globex' }
    expect(seen).toEqual([[[flagged], flagged]])
  })
})
