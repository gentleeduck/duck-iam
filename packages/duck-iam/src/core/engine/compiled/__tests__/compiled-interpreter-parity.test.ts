import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../../adapters/memory'
import { hasIamErrorCode, IamError, metaOf } from '../../../errors'
import { evaluate } from '../../../evaluate/evaluate'
import { rolesToPolicy } from '../../../rbac'
import type { AccessControl, IamRequest } from '../../../types'
import { validatePolicy, validateRole } from '../../../validate'
import { IamEngine } from '../../engine'
import { compileTable } from '../compiled.compile'
import { lookup } from '../compiled.lookup'
import type { CompiledTable } from '../compiled.types'

// The table is the verdict in both modes, so a table/interpreter divergence ships unseen by development runs.
// Each case asserts agreement AND the agreed value, so agreeing on the wrong answer still fails.

function both(
  roles: AccessControl.IRole[],
  policies: AccessControl.IPolicy[],
  request: IamRequest.IAccessRequest,
  combine: AccessControl.PolicyCombine = 'and',
  defaultEffect: AccessControl.Effect = 'deny',
): { interpreted: boolean; compiled: boolean } {
  const table = compileTable(roles, policies, combine, 'flat')
  const compiled = lookup(table, request.action, request.resource.type, request, defaultEffect)
  const rbac = rolesToPolicy(roles, 'flat')
  const all = rbac.rules.length === 0 ? policies : [rbac, ...policies]
  const interpreted = evaluate(all, request, defaultEffect, combine).allowed
  return { interpreted, compiled }
}

const REQUEST: IamRequest.IAccessRequest = {
  action: 'read',
  environment: { now: 1 },
  resource: { attributes: { min: 'not-a-number' }, type: 'post' },
  subject: { attributes: { lvl: 9 }, id: 'u', roles: ['admin'] },
}

/** A `$`-reference whose resolved operand is a string, so `gte` throws IamError with code IAM_CONDITION_OPERAND_TYPE. */
const THROWING_CONDITION: AccessControl.IConditionGroup = {
  all: [{ field: 'subject.attributes.lvl', operator: 'gte', value: '$resource.attributes.min' }],
}

describe('compiled table / interpreter parity (round 13)', () => {
  describe("A-F1 policyCombine 'first-applicable'", () => {
    const POLICIES: AccessControl.IPolicy[] = [
      {
        algorithm: 'deny-overrides',
        id: 'p0',
        name: 'p0',
        rules: [
          { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'a', priority: 0, resources: ['post'] },
        ],
      },
      {
        algorithm: 'deny-overrides',
        id: 'p1',
        name: 'p1',
        rules: [
          { actions: ['read'], conditions: { all: [] }, effect: 'deny', id: 'd', priority: 0, resources: ['post'] },
        ],
      },
    ]

    it("lookup() folds 'first-applicable' as 'and', so it must never receive it", () => {
      // Why the engine keeps this combine off the compiled path. The `every` fold under-allows rather than over-allows.
      expect(both([], POLICIES, REQUEST, 'first-applicable')).toEqual({ compiled: false, interpreted: true })
    })

    it('the engine answers through the interpreter, not an Evaluation error', async () => {
      const onError = vi.spyOn(console, 'error').mockImplementation(() => {})
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({ policies: POLICIES }),
        mode: 'development',
        policyCombine: 'first-applicable',
      })
      const decision = await engine.authorize(REQUEST)
      // The first applicable policy allows; XACML first-applicable stops there.
      expect({ allowed: decision.allowed, consoleErrors: onError.mock.calls.length }).toEqual({
        allowed: true,
        consoleErrors: 0,
      })
      onError.mockRestore()
    })
  })

  describe('A-F2 a throwable condition the fast path never reaches', () => {
    const policyWith = (conditions: AccessControl.IConditionGroup): AccessControl.IPolicy => ({
      algorithm: 'allow-overrides',
      id: 'p0',
      name: 'p0',
      rules: [
        {
          actions: ['read'],
          conditions: { all: [] },
          effect: 'allow',
          id: 'allow-literal',
          priority: 0,
          resources: ['post'],
        },
        { actions: ['*'], conditions, effect: 'deny', id: 'deny-wildcard', priority: 0, resources: ['post'] },
      ],
    })

    it('a $-resolved operand of the wrong type makes the policy Indeterminate in both engines', () => {
      expect(both([], [policyWith(THROWING_CONDITION)], REQUEST)).toEqual({ compiled: false, interpreted: false })
    })

    it('an omitted `value` key (type-valid: ICondition.value is optional) does too', () => {
      const conditions: AccessControl.IConditionGroup = {
        all: [{ field: 'subject.attributes.lvl', operator: 'gte' }],
      }
      expect(both([], [policyWith(conditions)], REQUEST)).toEqual({ compiled: false, interpreted: false })
    })

    it('a non-array group body, on which assertItems throws, does too', () => {
      // Deliberately malformed: a row that reached the store without validation.
      const conditions = { all: 'x' } as unknown as AccessControl.IConditionGroup
      expect(both([], [policyWith(conditions)], REQUEST)).toEqual({ compiled: false, interpreted: false })
    })

    it('a well-typed literal operand still takes the fast path (no blanket fallback)', () => {
      const conditions: AccessControl.IConditionGroup = {
        all: [{ field: 'subject.attributes.lvl', operator: 'gte', value: 5 }],
      }
      // Nothing can throw, so `mayThrow` stays false and the fast path's allow-overrides short-circuit is correct.
      // In the cases above that short-circuit would return before reaching the throw.
      expect(both([], [policyWith(conditions)], REQUEST)).toEqual({ compiled: true, interpreted: true })
    })
  })

  describe('A-F3 one rotten role permission must not poison unrelated grants', () => {
    it('rbacDynamic abstains per grant, matching rulesAbstainOnThrow', () => {
      const roles: AccessControl.IRole[] = [
        {
          id: 'admin',
          name: 'admin',
          permissions: [
            { action: 'read', conditions: THROWING_CONDITION, resource: 'post' },
            { action: 'read', resource: 'post', scope: 'org1' },
          ],
        },
      ]
      expect(both(roles, [], { ...REQUEST, scope: 'org1' })).toEqual({ compiled: true, interpreted: true })
    })

    it('rbacWildcard abstains per grant too', () => {
      const roles: AccessControl.IRole[] = [
        {
          id: 'admin',
          name: 'admin',
          permissions: [
            { action: '*', conditions: THROWING_CONDITION, resource: 'post' },
            { action: '*', resource: '*' },
          ],
        },
      ]
      expect(both(roles, [], REQUEST)).toEqual({ compiled: true, interpreted: true })
    })
  })

  // A person often holds several grants on the same thing, and one that applies is enough, wherever it stands.
  describe('several grants on one action and resource', () => {
    const when = (level: number): AccessControl.IConditionGroup => ({
      all: [{ field: 'subject.attributes.lvl', operator: 'eq', value: level }],
    })
    const GRANTS: [name: string, applies: boolean, grant: Partial<AccessControl.IPermission>][] = [
      ['plain', true, {}],
      ['in this scope', true, { scope: 'org1' }],
      ['in another scope', false, { scope: 'org2' }],
      ['whose condition is met', true, { conditions: when(9) }],
      ['whose condition is not met', false, { conditions: when(1) }],
      ['whose condition throws', false, { conditions: THROWING_CONDITION }],
    ]
    /** Where each of the three grants stands. */
    const PLACES: [name: string, places: [action: string, resource: string][]][] = [
      ['all on the pair itself', [0, 1, 2].map(() => ['read', 'post'])],
      ['all on one wildcard', [0, 1, 2].map(() => ['*', 'post'])],
      ['on the pair, then on wider wildcards', ['post', 'post', '*'].map((type, i) => [i === 0 ? 'read' : '*', type])],
      ['on wildcards, then on the pair', ['*', 'post', 'post'].map((type, i) => [i === 2 ? 'read' : '*', type])],
    ]
    type Holding = (grants: AccessControl.IPermission[]) => { held: string[]; roles: AccessControl.IRole[] }
    const roleEach = (grants: AccessControl.IPermission[]): AccessControl.IRole[] =>
      grants.map((grant, i) => ({ id: `role-${i}`, name: 'Role', permissions: [grant] }))
    const HOLDINGS: [name: string, hold: Holding][] = [
      ['one role has them all', (permissions) => ({ held: ['r'], roles: [{ id: 'r', name: 'Role', permissions }] })],
      ['a held role each', (grants) => ({ held: ['role-0', 'role-1', 'role-2'], roles: roleEach(grants) })],
      [
        'a role each that the held one inherits',
        (grants) => ({
          held: ['r'],
          roles: [
            { id: 'r', inherits: ['role-0', 'role-1', 'role-2'], name: 'R', permissions: [] },
            ...roleEach(grants),
          ],
        }),
      ],
    ]

    describe.each(HOLDINGS)('%s', (_holding, hold) => {
      it.each(PLACES)('%s: allowed when any of them applies', (_places, places) => {
        for (const first of GRANTS) {
          for (const second of GRANTS) {
            for (const third of GRANTS) {
              const three = [first, second, third]
              const { held, roles } = hold(
                three.map(([, , grant], i) => ({ action: places[i]![0], resource: places[i]![1], ...grant })),
              )
              const request = { ...REQUEST, scope: 'org1', subject: { ...REQUEST.subject, roles: held } }
              const allowed = three.some(([, applies]) => applies)
              expect(both(roles, [], request), three.map(([name]) => name).join(', ')).toEqual({
                compiled: allowed,
                interpreted: allowed,
              })
            }
          }
        }
      })
    })
  })

  // `resource.type` is required, but nothing checks it. `*` covers a request without one. `org.*` cannot be compared
  // with it: the interpreter then answers by the order of the roles, so the table refuses to answer at all.
  describe('a request whose action or resource type is not a string', () => {
    const GRANTS: [string, string][] = [
      ['*', '*'],
      ['*', 'org.*'],
      ['*', 'org:*'],
      ['post:*', '*'],
      ['*', 'post'],
      ['read', '*'],
      ['read', 'org.*'],
    ]
    const ODD: [unknown, unknown][] = [undefined, null, 5].flatMap((v): [unknown, unknown][] => [
      ['read', v],
      [v, 'org.team'],
      [v, v],
    ])
    const requestFor = ([action, type]: [unknown, unknown]): IamRequest.IAccessRequest =>
      ({ ...REQUEST, action, resource: { attributes: {}, type } }) as IamRequest.IAccessRequest

    it("gets the interpreter's answer or none", () => {
      const outcomes = { allowed: 0, denied: 0, refused: 0 }
      for (const first of GRANTS) {
        for (const second of GRANTS) {
          const permissions = [first, second].map(([action, resource]) => ({ action, resource }))
          const roles = [{ id: 'admin', name: 'Admin', permissions }]
          for (const odd of ODD) {
            let answers: ReturnType<typeof both>
            try {
              answers = both(roles, [], requestFor(odd))
            } catch (err) {
              expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED'), String(err)).toBe(true)
              outcomes.refused++
              continue
            }
            expect(answers.compiled, `${JSON.stringify([first, second])} ${odd}`).toBe(answers.interpreted)
            outcomes[answers.compiled ? 'allowed' : 'denied']++
          }
        }
      }
      // Each outcome is reached, so none of the loops above is vacuous.
      for (const count of Object.values(outcomes)) expect(count).toBeGreaterThan(50)
    })

    it('is left to the policies when no role grants its action', () => {
      const roles = [{ id: 'admin', name: 'Admin', permissions: [{ action: 'update', resource: 'org.*' }] }]
      const readAll: AccessControl.IPolicy = {
        algorithm: 'deny-overrides',
        id: 'read-all',
        name: 'Read all',
        rules: [
          { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'r', priority: 1, resources: ['*'] },
        ],
      }
      expect(both(roles, [readAll], requestFor(['read', undefined]))).toEqual({ compiled: true, interpreted: true })
    })

    it('is allowed by `*` on `*`, and denied through the engine when a pattern stands in the way', async () => {
      const all = { action: '*', resource: '*' }
      const answer = async (mode: 'development' | 'production', permissions: AccessControl.IPermission[]) => {
        const errors: string[] = []
        const engine = new IamEngine({
          adapter: new IamMemoryAdapter({ roles: [{ id: 'admin', name: 'Admin', permissions }] }),
          hooks: { onError: (err) => void errors.push(err.message) },
          mode,
        })
        const result = await engine.authorize(requestFor(['read', undefined]))
        return { allowed: typeof result === 'boolean' ? result : result.allowed, errors }
      }
      for (const mode of ['development', 'production'] as const) {
        expect(await answer(mode, [all])).toEqual({ allowed: true, errors: [] })
        expect(await answer(mode, [all, { action: '*', resource: 'org.*' }])).toEqual({
          allowed: false,
          errors: ['IAM_VALIDATION_FAILED'],
        })
      }
    })
  })

  // Nothing checks what an adapter returns. Production answers from the table alone, so the table has to refuse a row
  // it cannot read, by name, or read it as the interpreter does.
  describe('a stored row with one wrong value', () => {
    const ROLE = ['roles', 1]
    const PERMISSION = [...ROLE, 'permissions', 0]
    const POLICY = ['policies', 0]
    const RULE = [...POLICY, 'rules', 0]
    const CONDITION = [...RULE, 'conditions', 'all', 0]
    const FIELDS = [
      ROLE,
      ...['id', 'inherits', 'scope', 'permissions'].map((key) => [...ROLE, key]),
      [...ROLE, 'inherits', 0],
      PERMISSION,
      ...['action', 'resource', 'scope', 'conditions'].map((key) => [...PERMISSION, key]),
      POLICY,
      ...['id', 'algorithm', 'targets', 'rules'].map((key) => [...POLICY, key]),
      ...['roles', 'actions', 'resources'].flatMap((key) => [
        [...POLICY, 'targets', key],
        [...POLICY, 'targets', key, 0],
      ]),
      RULE,
      ...['id', 'effect', 'priority', 'actions', 'resources', 'conditions'].map((key) => [...RULE, key]),
      [...RULE, 'actions', 0],
      [...RULE, 'resources', 0],
      [...RULE, 'conditions', 'all'],
      CONDITION,
      ...['field', 'operator', 'value'].map((key) => [...CONDITION, key]),
    ]
    const CONDITIONS = [
      { all: [] },
      { any: [] },
      { none: [] },
      { all: [null] },
      { all: [], any: [] },
      { field: 'subject.id', operator: 'eq', value: 'u' },
    ]
    const WRONG: unknown[] = [
      undefined,
      null,
      '',
      'edit',
      '*',
      0,
      5,
      Number.NaN,
      true,
      false,
      {},
      [],
      '$subject.id',
    ].concat([[null], [5], ['edit'], ['*'], [['edit']], [{}], ...CONDITIONS])
    /** The action and the resource of the role's grant and of the policy's rule: wildcards are read by other code. */
    const PATTERNS = [
      ['edit', 'doc', 'edit', 'doc'],
      ['*', 'doc', 'edit', 'doc'],
      ['edit', 'doc', '*', 'doc'],
      ['edit', '*', '*', '*'],
    ] as const
    type Rows = { roles: AccessControl.IRole[]; policies: AccessControl.IPolicy[] }

    const rows = (pattern: (typeof PATTERNS)[number], effect: 'allow' | 'deny', algorithm: string): Rows => ({
      policies: [
        {
          algorithm: algorithm as AccessControl.CombiningAlgorithm,
          id: 'p',
          name: 'P',
          rules: [
            {
              actions: [pattern[2]],
              conditions: { all: [{ field: 'subject.id', operator: 'eq', value: 'u' }] },
              effect,
              id: 'r0',
              priority: 2,
              resources: [pattern[3]],
            },
            { actions: ['edit'], conditions: { all: [] }, effect: 'allow', id: 'r1', priority: 1, resources: ['doc'] },
          ],
          targets: { actions: [pattern[2]], resources: [pattern[3]], roles: ['staff'] },
        },
      ],
      roles: [
        { id: 'base', name: 'Base', permissions: [{ action: 'view', resource: 'doc' }] },
        { id: 'staff', inherits: ['base'], name: 'Staff', permissions: [{ action: pattern[0], resource: pattern[1] }] },
      ],
    })

    const change = (root: Rows, path: (string | number)[], value: unknown): Rows => {
      const copy = structuredClone(root)
      const parent = path.slice(0, -1).reduce<object>((node, key) => Reflect.get(node, key), copy)
      Reflect.set(parent, path.at(-1) as string, value)
      return copy
    }
    const nameOf = (path: (string | number)[]): string =>
      path.join('.').replace('roles.1', 'role').replace('policies.0', 'policy')

    const requestsOf = (...held: string[][]): IamRequest.IAccessRequest[] =>
      held.flatMap((roles) =>
        ['view', 'edit'].map((action) => ({
          action,
          environment: { now: 1 },
          resource: { attributes: {}, type: 'doc' },
          subject: { attributes: {}, id: 'u', roles },
        })),
      )

    /** What is wrong with how the changed row is read, if anything. */
    const problemWith = (
      { policies, roles }: Rows,
      kind: string | number | undefined,
      requests: IamRequest.IAccessRequest[],
    ): string | undefined => {
      let table: CompiledTable
      try {
        table = compileTable(roles, policies, 'and', 'flat')
      } catch (err) {
        if (!(err instanceof IamError) || err.code !== 'IAM_POLICY_COMPILE_FAILED') return `ends the build with ${err}`
        const { detail, policyId } = metaOf(err, 'IAM_POLICY_COMPILE_FAILED')
        const ofRole = kind === 'roles'
        const named = ofRole ? /^role ("staff"|at index 1)/.test(detail) : policyId === 'p' || /at index 0/.test(detail)
        if (!named) return `is refused without saying which row it is in: ${policyId}: ${detail}`
        const { valid } = ofRole ? validateRole(roles[1]) : validatePolicy(policies[0])
        return valid ? `is refused although the validator accepts it: ${detail}` : undefined
      }
      const rbac = rolesToPolicy(roles, 'flat')
      const all = rbac.rules.length === 0 ? policies : [rbac, ...policies]
      for (const request of requests) {
        for (const defaultEffect of ['deny', 'allow'] as const) {
          const compiled = lookup(table, request.action, 'doc', request, defaultEffect)
          const interpreted = evaluate(all, request, defaultEffect, 'and').allowed
          if (compiled === interpreted) continue
          return `makes the table say ${compiled} and the interpreter ${interpreted}: ${JSON.stringify({ defaultEffect, policies, request, roles })}`
        }
      }
      return undefined
    }

    it.each(FIELDS.map((path) => [nameOf(path), path] as const))('%s', (_name, path) => {
      const problems = new Map<string, string>()
      for (const value of WRONG) {
        // Somebody who holds the very id that is wrong.
        const holdsIt = path === FIELDS[1] ? [[value as string]] : []
        const requests = requestsOf(['base'], ['staff', 'base'], [], ...holdsIt)
        for (const pattern of PATTERNS) {
          for (const algorithm of ['deny-overrides', 'allow-overrides', 'first-match'] as const) {
            for (const effect of ['allow', 'deny'] as const) {
              const changed = change(rows(pattern, effect, algorithm), path, value)
              const problem = problemWith(changed, path[0], requests)
              const shown = typeof value === 'number' ? String(value) : (JSON.stringify(value) ?? 'undefined')
              if (problem !== undefined && !problems.has(shown)) problems.set(shown, problem)
            }
          }
        }
      }
      expect([...problems].map(([value, problem]) => `${value} ${problem}`)).toEqual([])
    })
  })

  it.each([
    ['plain', {}],
    ['scoped', { scope: 'org1' }],
    ['wildcard', { action: '*' }],
  ])('a %s grant stored with `conditions: null` has no conditions', (_, extra) => {
    const conditions = null as unknown as undefined
    const roles = [
      { id: 'admin', name: 'admin', permissions: [{ action: 'read', conditions, resource: 'post', ...extra }] },
    ]
    expect(both(roles, [], { ...REQUEST, scope: 'org1' })).toEqual({ compiled: true, interpreted: true })
  })

  // SECURITY: whoever wrote them meant to limit the grant. Read as no conditions, it would be given to every holder.
  it.each([
    ['plain', {}],
    ['scoped', { scope: 'org1' }],
    ['wildcard', { action: '*' }],
  ])('a %s grant whose stored conditions cannot be read is no grant', (_, extra) => {
    for (const unreadable of ['', 0, false, Number.NaN, 'admin', 5, true]) {
      const conditions = unreadable as unknown as AccessControl.IConditionGroup
      const roles = [
        { id: 'admin', name: 'admin', permissions: [{ action: 'read', conditions, resource: 'post', ...extra }] },
      ]
      const request = { ...REQUEST, scope: 'org1' }
      expect(both(roles, [], request), `${unreadable}`).toEqual({ compiled: false, interpreted: false })
    }
  })

  describe('A-F4 a duplicate role id casts no phantom RBAC vote', () => {
    // `compileTable` reads permissions positionally from the array, but roleId is
    // last-wins - so the middle entry's grant is held by nobody.
    const SHADOWED: [string, Partial<AccessControl.IPermission>][] = [
      ['plain', {}],
      ['scoped', { scope: 'org1' }],
      ['conditional', { conditions: { all: [{ field: 'subject.id', operator: 'eq', value: 'u' }] } }],
      ['wildcard', { action: '*' }],
    ]
    // 40 roles nobody holds put the duplicate past the first 32.
    const rolesWith = (shadowed: Partial<AccessControl.IPermission>): AccessControl.IRole[] => [
      ...Array.from({ length: 40 }, (_, i) => ({ id: `pad-${i}`, name: 'Pad', permissions: [] })),
      { id: 'real', name: 'Real', permissions: [{ action: 'write', resource: 'doc' }] },
      { id: 'dup', name: 'Shadowed', permissions: [{ action: 'read', resource: 'post', ...shadowed }] },
      { id: 'dup', name: 'Survivor', permissions: [] },
    ]
    const request: IamRequest.IAccessRequest = { ...REQUEST, subject: { ...REQUEST.subject, roles: ['dup'] } }

    it.each(SHADOWED)('availability: the ABAC allow is not cancelled by a %s grant nobody holds', (_, shadowed) => {
      const policies: AccessControl.IPolicy[] = [
        {
          algorithm: 'deny-overrides',
          id: 'p0',
          name: 'p0',
          rules: [
            { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'a', priority: 0, resources: ['post'] },
          ],
        },
      ]
      expect(both(rolesWith(shadowed), policies, request, 'and', 'deny')).toEqual({ compiled: true, interpreted: true })
    })

    it.each(SHADOWED)("security: a %s phantom vote does not fail open under defaultEffect 'allow'", (_, shadowed) => {
      const policies: AccessControl.IPolicy[] = [
        {
          algorithm: 'deny-overrides',
          id: 'p0',
          name: 'p0',
          rules: [
            { actions: ['read'], conditions: { all: [] }, effect: 'deny', id: 'd', priority: 0, resources: ['post'] },
          ],
        },
      ]
      expect(both(rolesWith(shadowed), policies, request, 'allow-overrides', 'allow')).toEqual({
        compiled: false,
        interpreted: false,
      })
    })
  })
})
