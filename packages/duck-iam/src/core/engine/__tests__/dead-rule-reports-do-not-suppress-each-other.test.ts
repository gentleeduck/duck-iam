import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'
import {
  reportDeadConditionPaths,
  reportDeadPolicyTargets,
  reportUnmatchableRules,
  reportUnreachableRoleTargets,
} from '../engine.libs'

// reportUnmatchableRules and reportDeadConditionPaths dedupe independently, but both were once handed the same
// "already reported" set. reportUnmatchableRules's key is the fixed string "<policy>\0<rule>\0unmatchable"; a
// condition whose field is literally that word makes reportDeadConditionPaths compute the identical key for the
// same rule. Sharing one set meant whichever ran first (the condition-path check) silently swallowed the other's
// distinct, unrelated warning about the same rule - including one about a deny that can never fire.

const POST = { attributes: {}, id: 'p1', type: 'post' }
const ROLES: AccessControl.IRole[] = [{ id: 'writer', name: 'W', permissions: [] }]

describe('a rule dead for two unrelated reasons at once reports both', () => {
  it('reports the empty "actions" list and the dead condition path, not just one', async () => {
    const reported: string[] = []
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'p',
      name: 'P',
      rules: [
        {
          actions: ['delete'],
          conditions: { all: [] },
          effect: 'allow',
          id: 'allow',
          priority: 1,
          resources: ['post'],
        },
        {
          // Empty actions alone makes reportUnmatchableRules key this "p\0deny\0unmatchable".
          actions: [],
          // A field literally named "unmatchable" makes reportDeadConditionPaths key this rule the same way.
          conditions: { all: [{ field: 'unmatchable', operator: 'eq', value: true }] },
          effect: 'deny',
          id: 'deny',
          priority: 10,
          resources: ['post'],
        },
      ],
    }
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ assignments: { u1: ['writer'] }, policies: [policy], roles: ROLES }),
      hooks: { onPolicyError: (e: Error) => reported.push(e.message) },
      mode: 'production',
    })

    expect(await engine.can('u1', 'delete', POST)).toBe(true)
    expect(reported).toHaveLength(2)
    expect(reported.some((m) => m.includes('empty "actions" list'))).toBe(true)
    expect(reported.some((m) => m.includes('resolves to null on every request'))).toBe(true)
  })
})

// `explain()` and `first-applicable` run these on stored rows nothing has checked yet.
describe('a report reaches every policy and rule, whatever stands before it', () => {
  type Report = (err: Error, policyId: string) => void

  const CONDITION = { field: 'subject.id', operator: 'eq', value: 'u1' } as const
  const rule = (id: string, extra: Partial<AccessControl.IRule> = {}): AccessControl.IRule => ({
    actions: ['delete'],
    conditions: { all: [] },
    effect: 'deny',
    id,
    priority: 1,
    resources: ['post'],
    ...extra,
  })
  const policy = (id: string, rules: unknown, targets?: AccessControl.IPolicy['targets']) =>
    ({ algorithm: 'deny-overrides', id, name: id, rules, targets }) as AccessControl.IPolicy

  /** Nothing to report in any of these. */
  const QUIET = [policy('no-rules', undefined), policy('empty', []), policy('sound', [rule('r')])]

  /** `policy | what the message names`, for each thing reported. */
  function reported(run: (report: Report) => void, named: RegExp): string[] {
    const out: string[] = []
    run((err, policyId) => out.push(`${policyId} | ${named.exec(err.message)?.[0]}`))
    return out
  }

  it('a rule nothing can match', () => {
    const dead = rule('dead', { actions: [] })
    const lastOfNone = rule('none', { conditions: { none: [CONDITION, { all: [] }] } })
    const policies = [...QUIET, policy('a', [null, 'text', rule('r'), dead, lastOfNone]), policy('b', [dead])]
    expect(reported((report) => reportUnmatchableRules(policies, new Set(), report), /rule "\w+"/)).toEqual([
      'a | rule "dead"',
      'a | rule "none"',
      'b | rule "dead"',
    ])
  })

  it('a path nothing can resolve', () => {
    const conditions = (...items: unknown[]) => ({ conditions: { all: items } as AccessControl.IConditionGroup })
    const late = rule('late', conditions(CONDITION, { ...CONDITION, field: 'usr.id' }))
    const nested = rule('nested', conditions(CONDITION, { any: [CONDITION, { ...CONDITION, field: 'nope.id' }] }))
    const policies = [...QUIET, policy('a', [null, rule('r'), late, nested]), policy('b', [late])]
    expect(reported((report) => reportDeadConditionPaths(policies, new Set(), report), /reads "[\w.]+"/)).toEqual([
      'a | reads "usr.id"',
      'a | reads "nope.id"',
      'b | reads "usr.id"',
    ])
  })

  it('targets no rule can match, and a rule its own targets exclude', () => {
    const policies = [
      ...QUIET,
      // The second target is the one that admits the rule, so there is nothing to report.
      policy('live', [rule('r')], { actions: ['read', 'delete'], resources: ['comment', 'post'] }),
      // A rule with no actions has a report of its own; its resources are still compared.
      policy('a', [rule('r', { actions: [] })], { actions: ['delete'], resources: ['psot'] }),
      policy('b', [rule('r')], { actions: ['delte'], resources: ['psot'] }),
      policy('c', [rule('r'), rule('s', { actions: ['read'] }), rule('t', { actions: ['edit'] })], {
        actions: ['delete'],
      }),
    ]
    const named = /targets\.\w+ \["\w+"\], which no rule|rule "\w+" has \w+/
    expect(reported((report) => reportDeadPolicyTargets(policies, new Set(), report), named)).toEqual([
      'a | targets.resources ["psot"], which no rule',
      'b | targets.actions ["delte"], which no rule',
      'b | targets.resources ["psot"], which no rule',
      'c | rule "s" has actions',
      'c | rule "t" has actions',
    ])
  })

  it('a targeted role nothing defines', () => {
    const rules = [rule('r')]
    const policies = [
      ...QUIET,
      policy('no-roles', rules, { actions: ['delete'] }),
      policy('a', rules, { roles: ['writer', 'ghost'] }),
      policy('b', rules, { roles: ['phantom', 'writer'] }),
    ]
    const roles = [{ id: 'reader', name: 'R', permissions: [] }, ...ROLES]
    expect(
      reported((report) => reportUnreachableRoleTargets(policies, roles, new Set(), report), /role "\w+"/),
    ).toEqual(['a | role "ghost"', 'b | role "phantom"'])
  })
})
