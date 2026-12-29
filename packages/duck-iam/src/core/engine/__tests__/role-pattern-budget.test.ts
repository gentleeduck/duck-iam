import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { MAX_REGEX_STEPS } from '../../conditions/conditions.libs'
import { hasIamErrorCode } from '../../errors'
import { evaluate } from '../../evaluate/evaluate'
import { rolesToPolicy } from '../../rbac'
import { IAM_RBAC_POLICY_ID } from '../../rbac/rbac.libs'
import type { AccessControl } from '../../types'
import { rulesPatternSteps } from '../../validate/validate.libs'
import { compileTable } from '../compiled/compiled.compile'
import { lookup } from '../compiled/compiled.lookup'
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

/** One conditions object, which two permissions of two roles share. */
const SHARED = matches('x', SLOW)

const roles: AccessControl.IRole[] = [
  { id: 'a', name: 'A', permissions: [grant('x', SLOW)] },
  { id: 'twin1', name: 'Twin 1', permissions: [{ action: 'read', conditions: SHARED, resource: 'doc' }] },
  { id: 'twin2', name: 'Twin 2', permissions: [{ action: 'read', conditions: SHARED, resource: 'doc' }] },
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

/**
 * An engine of each mode over `policies`, with `u` assigned `held`, and the policies each reported, by id and code.
 * A refused rule of the roles' policy is reported with its own error, named by its message.
 */
function engines(policies: AccessControl.IPolicy[] = [], held: string[] = []) {
  const reported: [string, string][] = []
  const onPolicyError = (error: Error, policyId: string) => {
    reported.push([policyId, hasIamErrorCode(error, 'IAM_POLICY_COMPILE_FAILED') ? 'budget' : error.message])
  }
  const adapter = new IamMemoryAdapter({ assignments: { u: held }, policies, roles })
  const make = (mode: Mode) =>
    new IamEngine<string, string, string, string, Mode>({ adapter, hooks: { onPolicyError }, mode })
  return { development: make('development'), production: make('production'), reported }
}

/**
 * What `authorize()` and `can()` answer in each mode, and `explain()` in development, for a subject holding `held`,
 * and what `authorize()` reported.
 */
async function answers(held: string[], scope?: string, policies: AccessControl.IPolicy[] = []) {
  const { development, production, reported } = engines(policies, held)
  const subject = { attributes: {}, id: 'u', roles: held }
  const request = { action: 'read', resource: doc, scope, subject }
  const out: Record<string, boolean> = {}
  const can: Record<string, boolean> = {}
  for (const [mode, engine] of [
    ['production', production],
    ['development', development],
  ] as const) {
    const decision = await engine.authorize(request)
    out[mode] = typeof decision === 'boolean' ? decision : decision.allowed
  }
  const authorized = [...reported]
  for (const [mode, engine] of [
    ['production', production],
    ['development', development],
  ] as const) {
    can[mode] = await engine.can('u', 'read', doc, undefined, scope)
  }
  const explained = await (development as IamEngine<string, string, string, string, 'development'>).explain(
    'u',
    'read',
    doc,
    undefined,
    scope,
  )
  return { answers: out, can, explained, reported: authorized }
}

/** How many times `pattern` ran against `value` while `run` ran. */
function regexRuns(pattern: string, value: string, run: () => unknown): number | Promise<number> {
  const test = RegExp.prototype.test
  let runs = 0
  RegExp.prototype.test = function (this: RegExp, input: string): boolean {
    if (this.source === pattern && input === value) runs++
    return test.call(this, input)
  }
  let ran: unknown
  try {
    ran = run()
  } catch (error) {
    RegExp.prototype.test = test
    throw error
  }
  if (!(ran instanceof Promise)) {
    RegExp.prototype.test = test
    return runs
  }
  return ran.then(
    () => {
      RegExp.prototype.test = test
      return runs
    },
    (error: unknown) => {
      RegExp.prototype.test = test
      throw error
    },
  )
}

/** A value of `x` that {@link SLOW} does not match. */
const MISS = 'no match here'
const miss = { ...doc, attributes: { ...doc.attributes, x: MISS } }

/**
 * What the compiled table and the interpreter, handed `roles` as they are, answer for a subject holding `held` and
 * `resource`, and how many times each ran {@link SLOW} on {@link MISS}, once warmed.
 */
function direct(held: string[], resource: typeof doc, onError?: (error: Error) => void) {
  const request = {
    action: 'read',
    environment: { now: 1 },
    resource,
    subject: { attributes: {}, id: 'u', roles: held },
  }
  const table = compileTable(roles, [], 'and', 'flat')
  const rbac = rolesToPolicy(roles, 'flat')
  const looked = lookup(table, 'read', 'doc', request, 'deny', onError)
  const evaluated = evaluate([rbac], request, 'deny', 'and', onError).allowed
  return {
    interpreted: [evaluated, regexRuns(SLOW, MISS, () => evaluate([rbac], request, 'deny', 'and', onError))],
    table: [looked, regexRuns(SLOW, MISS, () => lookup(table, 'read', 'doc', request, 'deny', onError))],
  }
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
    const { answers: out, can, explained, reported } = await answers(held)
    expect(out).toEqual({ development: allowed, production: allowed })
    // explain() refuses what authorize() and can() refuse, and names why on each rule it leaves out.
    expect(can).toEqual({ development: allowed, production: allowed })
    expect(explained.decision.allowed).toBe(allowed)
    const traced = explained.policies.find((policy) => policy.policyId === IAM_RBAC_POLICY_ID)
    const refused = (traced?.rules ?? []).filter((rule) => rule.conditionError?.includes('most one check may spend'))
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
    expect(refused.length > 0).toBe(overBudget)
    for (const rule of refused) expect(rule.matched).toBe(false)
  })

  it('runs the pattern of a grant that roles held pass on once a check, as it charges it once', async () => {
    const { development, production } = engines([], ['heir', 'heir2', 'a'])
    // Warmed first, so the pattern is compiled before it is counted. Development runs the table beside the
    // interpreter, so each runs it once.
    expect(await production.can('u', 'read', miss)).toBe(false)
    expect(await regexRuns(SLOW, MISS, () => production.can('u', 'read', miss))).toBe(1)
    expect(await development.can('u', 'read', miss)).toBe(false)
    expect(await regexRuns(SLOW, MISS, () => development.can('u', 'read', miss))).toBe(2)
    expect(direct(['heir', 'heir2', 'a'], miss)).toEqual({ interpreted: [false, 1], table: [false, 1] })
    expect(direct(['heir', 'heir2', 'a'], doc).interpreted[0]).toBe(true)
  })

  it('runs one conditions object that two permissions share once a check, as it charges it once', () => {
    // The engine gives each permission a copy of its own when it loads the roles, each charged and run once; the
    // table and the interpreter, handed the roles, keep one object.
    const reported: string[] = []
    const onError = (error: Error) => {
      reported.push(hasIamErrorCode(error, 'IAM_POLICY_COMPILE_FAILED') ? 'budget' : error.message)
    }
    expect(direct(['twin1', 'twin2'], miss, onError)).toEqual({ interpreted: [false, 1], table: [false, 1] })
    expect(direct(['twin1', 'twin2'], doc, onError)).toEqual({ interpreted: [true, 0], table: [true, 0] })
    expect(reported).toEqual([])
  })

  it('throws again for every grant that shares conditions that threw, without running them again', () => {
    const throwing: AccessControl.IConditionGroup = {
      all: [
        { field: 'resource.attributes.q', operator: 'matches', value: QUICK },
        { field: 'subject.attributes.lvl', operator: 'gte', value: '$resource.attributes.min' },
      ],
    }
    const both: AccessControl.IRole[] = [
      { id: 'one', name: 'One', permissions: [{ action: 'read', conditions: throwing, resource: 'doc' }] },
      { id: 'two', name: 'Two', permissions: [{ action: 'read', conditions: throwing, resource: 'doc' }] },
    ]
    const request = {
      action: 'read',
      environment: { now: 1 },
      resource: { attributes: { min: 'text', q: 'a-b-c' }, id: 'd1', type: 'doc' },
      subject: { attributes: { lvl: 9 }, id: 'u', roles: ['one', 'two'] },
    }
    const codes: string[] = []
    const onError = (error: Error) => {
      codes.push(hasIamErrorCode(error, 'IAM_CONDITION_OPERAND_TYPE') ? 'operand' : error.message)
    }
    const table = compileTable(both, [], 'and', 'flat')
    expect(lookup(table, 'read', 'doc', request, 'deny', onError)).toBe(false)
    expect(regexRuns(QUICK, 'a-b-c', () => lookup(table, 'read', 'doc', request, 'deny', onError))).toBe(1)
    const rbac = rolesToPolicy(both, 'flat')
    expect(evaluate([rbac], request, 'deny', 'and', onError).allowed).toBe(false)
    expect(regexRuns(QUICK, 'a-b-c', () => evaluate([rbac], request, 'deny', 'and', onError))).toBe(1)
    // Each grant reports what it threw, in the table and in the interpreter, as when each ran.
    expect(codes).toEqual(Array(8).fill('operand'))
  })

  it('lets explain() trace a grant within the budget, as authorize() reads it', async () => {
    const { explained } = await answers(['a', 'quick'])
    const traced = explained.policies.find((policy) => policy.policyId === IAM_RBAC_POLICY_ID)
    expect(traced?.rules.filter((rule) => rule.matched).length).toBeGreaterThan(0)
    expect(traced?.rules.some((rule) => rule.conditionError !== undefined)).toBe(false)
  })

  it('counts a grant of a role scoped elsewhere only where it is held', async () => {
    const globex = await answers(['a', 'scoped'], 'globex')
    expect([globex.answers, globex.can, globex.explained.decision.allowed]).toEqual([
      { development: true, production: true },
      { development: true, production: true },
      true,
    ])
    const acme = await answers(['a', 'scoped'], 'acme')
    expect([acme.answers, acme.can, acme.explained.decision.allowed]).toEqual([
      { development: false, production: false },
      { development: false, production: false },
      false,
    ])
  })

  it('charges the grants it holds before the policies, as the interpreter reads the roles first', async () => {
    // The grant and the deny's pattern go past the budget together, so the policy is Indeterminate: it holds a deny.
    const both = await answers(['a'], undefined, [slowDeny])
    expect(both.answers).toEqual({ development: false, production: false })
    expect([both.can, both.explained.decision.allowed]).toEqual([{ development: false, production: false }, false])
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
