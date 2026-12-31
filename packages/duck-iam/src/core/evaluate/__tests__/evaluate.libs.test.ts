import vm from 'node:vm'
import { describe, expect, it } from 'vitest'
import { keptInside } from '../../resolve/resolve'
import type { AccessControl, IamRequest } from '../../types'
import {
  bagProblem,
  combiners,
  policyApplies,
  policyTargetsActionResource,
  ruleApplies,
  ruleTargetsMatch,
  targetsProblem,
} from '../evaluate.libs'
import { iamEvaluate, iamEvaluatePolicyFast } from '../evaluate.public'

function makeReq(overrides: Partial<IamRequest.IAccessRequest> = {}): IamRequest.IAccessRequest {
  return {
    subject: { id: 'user-1', roles: ['editor'], attributes: { level: 5 } },
    action: 'read',
    resource: { type: 'post', id: 'post-1', attributes: { ownerId: 'user-1' } },
    ...overrides,
  }
}

function makeRule(overrides: Partial<AccessControl.IRule> = {}): AccessControl.IRule {
  return {
    id: 'r1',
    effect: 'allow',
    priority: 10,
    actions: ['read'],
    resources: ['post'],
    conditions: { all: [] },
    ...overrides,
  }
}

describe('ruleTargetsMatch()', () => {
  it('matches on exact action + resource', () => {
    expect(ruleTargetsMatch(makeRule(), makeReq())).toBe(true)
  })

  it('rejects a non-matching action without looking at resources', () => {
    expect(ruleTargetsMatch(makeRule({ actions: ['write'] }), makeReq())).toBe(false)
  })

  it('rejects a non-matching resource', () => {
    expect(ruleTargetsMatch(makeRule({ resources: ['comment'] }), makeReq())).toBe(false)
  })

  it('honours wildcard action and resource patterns', () => {
    expect(ruleTargetsMatch(makeRule({ actions: ['*'] }), makeReq())).toBe(true)
    expect(ruleTargetsMatch(makeRule({ resources: ['*'] }), makeReq())).toBe(true)
    expect(ruleTargetsMatch(makeRule({ actions: ['posts:*'] }), makeReq({ action: 'posts:read' }))).toBe(true)
  })

  it('routes through hierarchical matching when either side has a dot', () => {
    const req = makeReq({ resource: { attributes: {}, id: 'x', type: 'org.team.post' } })
    expect(ruleTargetsMatch(makeRule({ resources: ['org.*'] }), req)).toBe(true)
    // Bare parent must NOT match a dot-child.
    expect(ruleTargetsMatch(makeRule({ resources: ['org'] }), req)).toBe(false)
  })

  it('ignores conditions entirely - shape only', () => {
    const rule = makeRule({ conditions: { all: [{ field: 'subject.id', operator: 'eq', value: 'nobody' }] } })
    expect(ruleTargetsMatch(rule, makeReq())).toBe(true)
  })
})

describe('ruleApplies()', () => {
  it('is ruleTargetsMatch AND the condition tree', () => {
    const passing = makeRule({ conditions: { all: [{ field: 'subject.id', operator: 'eq', value: 'user-1' }] } })
    const failing = makeRule({ conditions: { all: [{ field: 'subject.id', operator: 'eq', value: 'nobody' }] } })
    expect(ruleApplies(passing, makeReq())).toBe(true)
    expect(ruleApplies(failing, makeReq())).toBe(false)
  })

  it('short-circuits false when the shape does not match, whatever the conditions say', () => {
    const rule = makeRule({ actions: ['delete'], conditions: { all: [] } })
    expect(ruleApplies(rule, makeReq())).toBe(false)
  })

  it('threads a per-instance regex cache through to the operator', () => {
    const regex = new Map<string, RegExp>()
    const rule = makeRule({ conditions: { all: [{ field: 'subject.id', operator: 'matches', value: '^user-' }] } })
    expect(ruleApplies(rule, makeReq(), { regex })).toBe(true)
    expect(regex.has('^user-')).toBe(true)
  })
})

describe('policyTargetsActionResource()', () => {
  const targeted: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'p',
    name: 'p',
    rules: [],
    targets: { actions: ['read'], resources: ['post'] },
  }

  it('an untargeted policy applies to everything', () => {
    expect(policyTargetsActionResource({ ...targeted, targets: undefined }, 'anything', 'anywhere')).toBe(true)
  })

  it('requires every declared dimension to match', () => {
    expect(policyTargetsActionResource(targeted, 'read', 'post')).toBe(true)
    expect(policyTargetsActionResource(targeted, 'write', 'post')).toBe(false)
    expect(policyTargetsActionResource(targeted, 'read', 'comment')).toBe(false)
  })

  it('an empty target array is treated as "unconstrained", not "matches nothing"', () => {
    const empty: AccessControl.IPolicy = { ...targeted, targets: { actions: [], resources: [] } }
    expect(policyTargetsActionResource(empty, 'anything', 'anywhere')).toBe(true)
  })

  it('ignores the roles dimension - that is policyApplies()', () => {
    const roleOnly: AccessControl.IPolicy = { ...targeted, targets: { roles: ['admin'] } }
    expect(policyTargetsActionResource(roleOnly, 'read', 'post')).toBe(true)
    expect(policyApplies(roleOnly, makeReq())).toBe(false)
    expect(policyApplies(roleOnly, makeReq({ subject: { attributes: {}, id: 'u', roles: ['admin'] } }))).toBe(true)
  })

  it('policyApplies treats a non-array subject.roles as no roles', () => {
    const roleOnly: AccessControl.IPolicy = { ...targeted, targets: { roles: ['admin'] } }
    const req = makeReq()
    const broken = { ...req, subject: { ...req.subject, roles: undefined as unknown as string[] } }
    expect(policyApplies(roleOnly, broken)).toBe(false)
  })
})

describe('combiners', () => {
  const allow = { effect: 'allow' as const, rule: makeRule({ id: 'a', priority: 1 }) }
  const deny = { effect: 'deny' as const, rule: makeRule({ effect: 'deny', id: 'd', priority: 2 }) }

  it('deny-overrides picks any deny before any allow', () => {
    expect(combiners['deny-overrides']([allow, deny], 'allow').effect).toBe('deny')
    expect(combiners['deny-overrides']([allow], 'deny').effect).toBe('allow')
  })

  it('allow-overrides picks any allow before any deny', () => {
    expect(combiners['allow-overrides']([deny, allow], 'deny').effect).toBe('allow')
    expect(combiners['allow-overrides']([deny], 'allow').effect).toBe('deny')
  })

  it('first-match and highest-priority pick the highest priority rule', () => {
    expect(combiners['first-match']([allow, deny], 'allow').rule?.id).toBe('d')
    expect(combiners['highest-priority']([allow, deny], 'allow').rule?.id).toBe('d')
  })

  it('first-match keeps source order on a priority tie', () => {
    const tie = { effect: 'deny' as const, rule: makeRule({ effect: 'deny', id: 'd-tie', priority: 1 }) }
    expect(combiners['first-match']([allow, tie], 'deny').rule?.id).toBe('a')
    expect(combiners['highest-priority']([allow, tie], 'deny').rule?.id).toBe('a')
  })

  it('every combiner falls back to the default effect with no matches and reports no rule', () => {
    for (const algo of ['deny-overrides', 'allow-overrides', 'first-match', 'highest-priority'] as const) {
      const res = combiners[algo]([], 'deny')
      expect(res.effect).toBe('deny')
      expect(res.rule).toBeUndefined()
      expect(combiners[algo]([], 'allow').effect).toBe('allow')
    }
  })
})

describe('bagProblem()', () => {
  // Made in another realm, as a value from a worker, an iframe or `node:vm` is: `instanceof` knows none of them.
  const foreign = vm.runInNewContext(
    '({ map: new Map([["lockdown", true]]), set: new Set(["lockdown"]), plain: { lockdown: true } })',
  )

  it('refuses a bag that holds no keys a condition reads, from any realm', () => {
    const bags: [string, unknown][] = [
      ['a Map of another realm', foreign.map],
      ['a Set of another realm', foreign.set],
      ['a Boolean object', new Boolean(true)],
      ['a Date', new Date(0)],
      ['URLSearchParams', new URLSearchParams('lockdown=true')],
      ['a typed array', new Uint8Array(1)],
      ['a Number object', new Number(1)],
      ['a String object', new String('lockdown')],
    ]
    for (const [name, bag] of bags) expect(bagProblem('environment', bag), name).toMatch(/^`environment` is /)
  })

  // A bag is refused as a path below one is, so the two say the same of a value and how to pass it instead.
  it('names a built-in that keeps what it holds inside as the path check does', () => {
    const bags: [string, object][] = [
      ['a Map', new Map([['lockdown', true]])],
      ['a Map of another realm', foreign.map],
      ['a WeakMap', new WeakMap()],
      ['a Set', new Set(['lockdown'])],
      ['a WeakSet', new WeakSet()],
      ['a promise', Promise.resolve({ lockdown: true })],
      ['URLSearchParams', new URLSearchParams('lockdown=true')],
      ['Headers', new Headers({ lockdown: 'true' })],
      ['FormData', new FormData()],
      ['a Date', new Date(0)],
    ]
    for (const [name, bag] of bags) {
      const kept = keptInside(bag)
      expect(kept, name).toBeDefined()
      expect(bagProblem('environment', bag), name).toBe(`\`environment\` is ${kept}`)
    }
  })

  it('reads a plain object of any realm, one with no prototype, and an instance of a class', () => {
    class Session {
      lockdown = true
    }
    const bags: [string, unknown][] = [
      ['a plain object', { lockdown: true }],
      ['a plain object of another realm', foreign.plain],
      ['an object with no prototype', Object.assign(Object.create(null), { lockdown: true })],
      ['an instance of a class', new Session()],
    ]
    for (const [name, bag] of bags) expect(bagProblem('environment', bag), name).toBeUndefined()
  })

  it('denies with a deny on the bag, where the bag from another realm skipped it', () => {
    const lockdown: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'lockdown',
      name: 'lockdown',
      rules: [
        makeRule({
          actions: ['*'],
          conditions: { all: [{ field: 'environment.lockdown', operator: 'eq', value: true }] },
          effect: 'deny',
          id: 'd',
          resources: ['*'],
        }),
        makeRule({ actions: ['*'], id: 'a', resources: ['*'] }),
      ],
    }
    for (const environment of [foreign.map, new Boolean(true), new URLSearchParams('lockdown=true')]) {
      expect(() => iamEvaluate([lockdown], makeReq({ environment }))).toThrow(
        expect.objectContaining({ code: 'IAM_VALIDATION_FAILED' }),
      )
    }
    expect(iamEvaluate([lockdown], makeReq({ environment: { lockdown: true } })).allowed).toBe(false)
  })
})

describe('targetsProblem() refuses targets that are no plain object', () => {
  const adminsOnly = (targets: unknown): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id: 'admins',
    name: 'Admins',
    rules: [makeRule({ actions: ['*'], resources: ['*'] })],
    targets: targets as never,
  })
  class Targets {
    get roles() {
      return ['admin']
    }
  }
  /** A class with a method named for a list, which `targets.roles` would read when the field is left out. */
  class RolesMethod {
    roles(): string[] {
      return ['admin']
    }
  }
  class RoleMap extends Map<string, string[]> {}
  /** A class that keeps its list in a private field, which no check can see, behind a method. */
  class PrivateRoles {
    readonly #roles = ['admin']
    getRoles(): string[] {
      return this.#roles
    }
  }
  /** A class with lists of its own and a method, which could read a list from a field no check sees. */
  class WithMethod {
    readonly actions = ['read']
    describe(): string {
      return 'targets'
    }
  }
  /** A class with a getter, which could name a list under a misspelt key the own-key check never sees. */
  class WithGetter {
    readonly actions = ['read']
    get role(): string[] {
      return ['admin']
    }
  }
  const NOT_PLAIN: [string, () => unknown][] = [
    ['a Map', () => new Map([['roles', ['admin']]])],
    ['an instance of a class whose getter names the roles', () => new Targets()],
    ['Object.create of an object', () => Object.create({ roles: ['admin'] })],
    ['a list', () => [['admin']]],
    ['an instance of a class with a method named for a list', () => new RolesMethod()],
    ['an instance of a class with a getter', () => new WithGetter()],
    ['an instance of a subclass of Map', () => new RoleMap([['roles', ['admin']]])],
    ['an instance of a class with a private list behind a method', () => new PrivateRoles()],
    ['an instance of a class with lists of its own and a method', () => new WithMethod()],
    [
      'Object.create of an object with no prototype',
      () => Object.create(Object.assign(Object.create(null), { role: ['admin'] })),
    ],
  ]

  it.each(NOT_PLAIN)('%s', (_, targets) => {
    expect(targetsProblem(adminsOnly(targets()))).toMatch(/^`targets` is/)
  })

  it.each(NOT_PLAIN)('so an editor is not let through by it: %s', (_, targets) => {
    const allowed = () => {
      try {
        return iamEvaluate([adminsOnly(targets())], makeReq()).allowed
      } catch {
        return 'refused'
      }
    }
    expect(allowed()).not.toBe(true)
  })

  it('reads a plain object, one with no prototype, and a plain object of another realm', () => {
    expect(targetsProblem(adminsOnly({ roles: ['admin'] }))).toBeUndefined()
    expect(targetsProblem(adminsOnly(vm.runInNewContext('({ roles: ["admin"] })')))).toBeUndefined()
    // Read, the policy is about admins only, so not applicable to an editor; refused, it would throw.
    expect(iamEvaluatePolicyFast(adminsOnly(vm.runInNewContext('({ roles: ["admin"] })')), makeReq())).toBeNull()
    expect(targetsProblem(adminsOnly(Object.assign(Object.create(null), { roles: ['admin'] })))).toBeUndefined()
    expect(iamEvaluate([adminsOnly({ roles: ['editor'] })], makeReq()).allowed).toBe(true)
  })

  // A custom adapter over an ORM, or a DTO from class-transformer, gives `targets` as an instance of a class whose lists
  // are its own fields. `validatePolicy` took it while the evaluators refused it, and every check the policy took part
  // in was denied.
  class TargetsRow {
    actions?: string[]
    resources?: string[]
    roles?: string[]
  }
  class AdminTargetsRow extends TargetsRow {}

  it('reads an instance of a class whose lists are its own fields and whose prototype holds only its constructor', () => {
    const row = Object.assign(new TargetsRow(), { roles: ['admin'] })
    expect(targetsProblem(adminsOnly(row))).toBeUndefined()
    expect(targetsProblem(adminsOnly(Object.assign(new AdminTargetsRow(), { roles: ['admin'] })))).toBeUndefined()
    // Read, the policy is about admins only, so not applicable to an editor; refused, it would throw.
    expect(iamEvaluatePolicyFast(adminsOnly(row), makeReq())).toBeNull()
  })

  // SECURITY: the own fields are still checked as a plain object's are.
  it('control: an instance of such a class still may not hold an unknown key or a null list', () => {
    expect(targetsProblem(adminsOnly(Object.assign(new TargetsRow(), { role: ['admin'] })))).toBe(
      '`targets` holds the unknown key "role"',
    )
    expect(targetsProblem(adminsOnly(Object.assign(new TargetsRow(), { roles: null })))).toBe('`targets.roles` is null')
  })
})
