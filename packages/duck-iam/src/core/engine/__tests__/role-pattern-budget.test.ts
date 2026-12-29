import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { MAX_REGEX_STEPS } from '../../conditions/conditions.libs'
import { hasIamErrorCode } from '../../errors'
import { IAM_RBAC_POLICY_ID } from '../../rbac/rbac.libs'
import type { AccessControl } from '../../types'
import { rulesPatternSteps } from '../../validate/validate.libs'
import { IamEngine } from '../engine'

// SECURITY: the literal `matches` patterns of the policies one check reads share one budget, and a policy that would go
// past it is Indeterminate before any of its patterns runs. The role permissions were left out of it: each role is held
// to the limit when it is saved, but a subject that holds many runs every one of their patterns, so two roles each just
// under the limit cost twice what one check may spend. Now the grants a check holds count too, in the compiled table
// and in the interpreter alike, at the place of the roles' policy, which is read first. Each grant held counts once,
// however many roles held pass it on. Past the budget, every grant held whose conditions hold a pattern abstains, which
// can only lose access, and the roles' policy is reported once.

/** About 488 million steps: one is within the budget, two are past it. */
const SLOW = 'foo.*bar.*baz'
/** About 6 million steps. */
const QUICK = '^a.*b.*c$'

const matches = (key: string, pattern: string): AccessControl.IConditionGroup => ({
  all: [{ field: `resource.attributes.${key}`, operator: 'matches', value: pattern }],
})
const grant = (key: string, pattern: string, action = 'read', resource = 'doc'): AccessControl.IPermission => ({
  action,
  conditions: matches(key, pattern),
  resource,
})

const roles: AccessControl.IRole[] = [
  { id: 'a', name: 'A', permissions: [grant('x', SLOW)] },
  { id: 'b', name: 'B', permissions: [grant('y', SLOW)] },
  { id: 'plain', name: 'Plain', permissions: [{ action: 'read', resource: 'doc' }] },
  { id: 'heir', inherits: ['a'], name: 'Heir', permissions: [] },
  { id: 'heir2', inherits: ['a'], name: 'Heir 2', permissions: [] },
  { id: 'quick', name: 'Quick', permissions: [grant('q', QUICK)] },
  { id: 'report', name: 'Report', permissions: [grant('y', SLOW, 'read', 'report')] },
  { id: 'scoped', name: 'Scoped', permissions: [grant('y', SLOW)], scope: 'acme' },
  { id: 'wild', name: 'Wild', permissions: [grant('y', SLOW, '*', 'doc')] },
  { id: 'pair', name: 'Pair', permissions: [grant('x', SLOW), grant('y', SLOW)] },
]

const doc = { attributes: { q: 'a-b-c', x: 'foo-bar-baz', y: 'foo-bar-baz', z: 'none' }, id: 'd1', type: 'doc' }

/** A policy that denies a read of a doc whose `z` matches {@link SLOW}, and allows the rest. */
const slowDeny: AccessControl.IPolicy = {
  algorithm: 'deny-overrides',
  id: 'slow-deny',
  name: 'Slow deny',
  rules: [
    {
      actions: ['read'],
      conditions: matches('z', SLOW),
      effect: 'deny',
      id: 'deny',
      priority: 100,
      resources: ['doc'],
    },
    { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'rest', priority: 1, resources: ['*'] },
  ],
}

type Mode = 'production' | 'development'

/** An engine of each mode over `policies`, and the policies each reported, by id and code. */
function engines(policies: AccessControl.IPolicy[] = []) {
  const reported: [string, string][] = []
  const onPolicyError = (error: Error, policyId: string) => {
    reported.push([policyId, hasIamErrorCode(error, 'IAM_POLICY_COMPILE_FAILED') ? 'budget' : error.message])
  }
  const adapter = new IamMemoryAdapter({ policies, roles })
  const make = (mode: Mode) =>
    new IamEngine<string, string, string, string, Mode>({ adapter, hooks: { onPolicyError }, mode })
  return { development: make('development'), production: make('production'), reported }
}

/** What `can()` and `authorize()` answer in each mode for a subject holding `held`, and what was reported. */
async function answers(held: string[], scope?: string, policies: AccessControl.IPolicy[] = []) {
  const { development, production, reported } = engines(policies)
  const subject = { attributes: {}, id: 'u', roles: held }
  const request = { action: 'read', resource: doc, scope, subject }
  const out: Record<string, boolean> = {}
  for (const [mode, engine] of [
    ['production', production],
    ['development', development],
  ] as const) {
    const decision = await engine.authorize(request)
    out[mode] = typeof decision === 'boolean' ? decision : decision.allowed
  }
  return { answers: out, reported }
}

describe('the pattern budget of a check counts the role permissions it holds', () => {
  it('holds the patterns it is checked with to what it measures', () => {
    const steps = (pattern: string) =>
      rulesPatternSteps([{ conditions: { all: [{ all: [] }, matches('x', pattern)] } }])
    expect(steps(SLOW)).toBeLessThanOrEqual(MAX_REGEX_STEPS)
    expect(steps(SLOW) * 2).toBeGreaterThan(MAX_REGEX_STEPS)
    expect(steps(SLOW) + steps(QUICK)).toBeLessThanOrEqual(MAX_REGEX_STEPS)
    expect(steps(QUICK)).toBeGreaterThan(0)
  })

  it.each([
    ['one grant with a pattern', ['a'], true],
    ['two that are within the budget together', ['a', 'quick'], true],
    ['a grant that two roles held pass on, counted once', ['heir', 'heir2', 'a'], true],
    ['a grant held for another action or resource, not counted', ['a', 'report'], true],
    ['two that go past it together: each abstains', ['a', 'b'], false],
    ['two of one role that go past it together', ['pair'], false],
    ['one through a wildcard and one through a cell', ['a', 'wild'], false],
    ['two past it, beside a grant without conditions, which still allows', ['a', 'b', 'plain'], true],
    ['a role listed twice, counted once', ['a', 'a'], true],
  ])('%s: the table and the interpreter answer alike', async (_name, held, allowed) => {
    const { answers: out, reported } = await answers(held)
    expect(out).toEqual({ development: allowed, production: allowed })
    // Past the budget the roles' policy is reported, once a check, in each mode.
    const overBudget = !allowed || held.includes('plain')
    expect(reported).toEqual(
      overBudget
        ? [
            [IAM_RBAC_POLICY_ID, 'budget'],
            [IAM_RBAC_POLICY_ID, 'budget'],
          ]
        : [],
    )
  })

  it('counts a grant of a role scoped elsewhere only where it is held', async () => {
    expect((await answers(['a', 'scoped'], 'globex')).answers).toEqual({ development: true, production: true })
    expect((await answers(['a', 'scoped'], 'acme')).answers).toEqual({ development: false, production: false })
  })

  it('charges the grants it holds before the policies, as the interpreter reads the roles first', async () => {
    // The grant and the deny's pattern go past the budget together, so the policy is Indeterminate: it holds a deny.
    const both = await answers(['a'], undefined, [slowDeny])
    expect(both.answers).toEqual({ development: false, production: false })
    expect(both.reported).toEqual([
      ['slow-deny', 'budget'],
      ['slow-deny', 'budget'],
    ])
    // Control: without a grant with a pattern, the policy's own is within it, and `z` does not match.
    expect((await answers(['plain'], undefined, [slowDeny])).answers).toEqual({ development: true, production: true })
  })

  it('gives each check a budget of its own, on can(), check() and permissions() alike', async () => {
    const { development, production } = engines()
    await development.admin.assignRole('two', 'a')
    await development.admin.assignRole('two', 'b')
    await development.admin.assignRole('one', 'a')
    for (const engine of [production, development]) {
      for (let i = 0; i < 2; i++) {
        expect(await engine.can('one', 'read', doc)).toBe(true)
        expect(await engine.can('two', 'read', doc)).toBe(false)
        const checked = await engine.check('two', 'read', doc)
        expect(typeof checked === 'boolean' ? checked : checked.allowed).toBe(false)
        const checks = [{ action: 'read', attributes: doc.attributes, resource: 'doc', resourceId: 'd1' }]
        expect(Object.values(await engine.permissions('one', checks))).toEqual([true])
        expect(Object.values(await engine.permissions('two', checks))).toEqual([false])
      }
    }
  })

  it('holds under first-applicable too, where the roles are read last', async () => {
    const development = new IamEngine<string, string, string, string, 'development'>({
      adapter: new IamMemoryAdapter({ roles }),
      mode: 'development',
      policyCombine: 'first-applicable',
    })
    const subject = { attributes: {}, id: 'u', roles: ['a', 'b'] }
    expect((await development.authorize({ action: 'read', resource: doc, subject })).allowed).toBe(false)
    const one = { ...subject, roles: ['a'] }
    expect((await development.authorize({ action: 'read', resource: doc, subject: one })).allowed).toBe(true)
  })
})
