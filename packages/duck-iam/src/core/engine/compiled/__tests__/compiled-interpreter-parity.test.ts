import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../../adapters/memory'
import { hasIamErrorCode } from '../../../errors'
import { evaluate } from '../../../evaluate/evaluate'
import { rolesToPolicy } from '../../../rbac'
import type { AccessControl, IamRequest } from '../../../types'
import { IamEngine } from '../../engine'
import { compileTable } from '../compiled.compile'
import { lookup } from '../compiled.lookup'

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
