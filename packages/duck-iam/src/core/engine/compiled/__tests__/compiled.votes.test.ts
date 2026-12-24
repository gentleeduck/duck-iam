import { describe, expect, it } from 'vitest'
import { evaluate } from '../../../evaluate/evaluate'
import { rolesToPolicy } from '../../../rbac'
import type { AccessControl, IamRequest } from '../../../types'
import { compileTable } from '../compiled.compile'
import { lookup } from '../compiled.lookup'

// A check gets votes from three places: the cell its action and resource share, the roles, and the policies that fit
// no cell. Every mix of what each can say has to combine the way the interpreter combines it, `failOpen` included.

/** What a source says: an effect of its own, `default` when it applies but decided nothing, `none` when it abstains. */
type Vote = AccessControl.Effect | 'default' | 'none'

const ALWAYS: AccessControl.IConditionGroup = { all: [] }
const MET: AccessControl.IConditionGroup = { all: [{ field: 'action', operator: 'eq', value: 'read' }] }
const UNMET: AccessControl.IConditionGroup = { all: [{ field: 'action', operator: 'eq', value: 'other' }] }
const THROWS = { all: [{ field: 'action', operator: 'nope', value: 1 }] } as unknown as AccessControl.IConditionGroup

const request: IamRequest.IAccessRequest = {
  action: 'read',
  environment: {},
  resource: { attributes: {}, type: 'post' },
  subject: { attributes: {}, id: 'u1', roles: ['held'] },
}

type PolicyCase = [name: string, vote: Vote, errors: number, rule?: Partial<AccessControl.IRule>, role?: string]

const POLICY_CASES: PolicyCase[] = [
  ['no policy', 'none', 0],
  ['an allow', 'allow', 0, { conditions: ALWAYS, effect: 'allow' }],
  ['a deny', 'deny', 0, { conditions: ALWAYS, effect: 'deny' }],
  ['a condition that is met', 'allow', 0, { conditions: MET, effect: 'allow' }],
  ['a deny whose condition is met', 'deny', 0, { conditions: MET, effect: 'deny' }],
  ['a condition that is not met', 'default', 0, { conditions: UNMET, effect: 'allow' }],
  ['a deny that throws', 'deny', 1, { conditions: THROWS, effect: 'deny' }],
  ['an allow that throws', 'default', 1, { conditions: THROWS, effect: 'allow' }],
  ['a deny for a role nobody here holds', 'none', 0, { conditions: ALWAYS, effect: 'deny' }, 'other'],
]

/** The policy of one case, in a cell when `action` is literal and outside every cell when it is a pattern. */
function policyOf(id: string, action: string, [, , , rule, role]: PolicyCase): AccessControl.IPolicy[] {
  if (rule === undefined) return []
  const whole = {
    actions: [action],
    conditions: ALWAYS,
    effect: 'allow',
    id: `${id}-rule`,
    priority: 0,
    ...rule,
  } as const
  return [
    {
      algorithm: 'deny-overrides',
      id,
      name: id,
      rules: [{ ...whole, resources: ['post'] }],
      ...(role !== undefined && { targets: { roles: [role] } }),
    },
  ]
}

const READ_POST = { action: 'read', resource: 'post' }
const ROLE_CASES: [name: string, vote: Vote, errors: number, roles: AccessControl.IRole[]][] = [
  ['no grant', 'none', 0, [{ id: 'held', name: 'Held', permissions: [{ action: 'read', resource: 'page' }] }]],
  ['a grant held', 'allow', 0, [{ id: 'held', name: 'Held', permissions: [READ_POST] }]],
  ['a grant another role has', 'default', 0, [{ id: 'other', name: 'Other', permissions: [READ_POST] }]],
  [
    'a grant in another scope',
    'default',
    0,
    [{ id: 'held', name: 'Held', permissions: [{ ...READ_POST, scope: 's' }] }],
  ],
  [
    'a grant that throws',
    'default',
    1,
    [{ id: 'held', name: 'Held', permissions: [{ ...READ_POST, conditions: THROWS }] }],
  ],
]

describe.each(['and', 'allow-overrides'] as const)('every mix of votes under %s', (combine) => {
  it.each(['allow', 'deny'] as const)('default %s: the verdict, failOpen and the errors are right', (defaultEffect) => {
    let mixes = 0
    for (const cell of POLICY_CASES) {
      for (const [roleName, roleVote, roleErrors, roles] of ROLE_CASES) {
        for (const residual of POLICY_CASES) {
          const mix = `cell: ${cell[0]}; roles: ${roleName}; outside every cell: ${residual[0]}`
          const policies = [...policyOf('cell', 'read', cell), ...policyOf('residual', '*', residual)]
          const votes = [cell[1], roleVote, residual[1]].filter((vote) => vote !== 'none')
          const effects = votes.map((vote) => (vote === 'default' ? defaultEffect : vote))
          if (effects.length === 0) effects.push(defaultEffect)
          const allowed = combine === 'and' ? !effects.includes('deny') : effects.includes('allow')
          const onDefault = votes.length === 0 || votes.includes('default')
          // Under allow-overrides an allow by a rule decides whatever the fallback says, so nothing rests on it.
          const failOpen =
            allowed &&
            onDefault &&
            defaultEffect === 'allow' &&
            !(combine === 'allow-overrides' && votes.includes('allow'))

          const table = compileTable(roles, policies, combine)
          const signals: { failOpen?: boolean } = {}
          let errors = 0
          const onError = (): void => {
            errors++
          }
          expect(lookup(table, 'read', 'post', request, defaultEffect, onError, signals), mix).toBe(allowed)
          expect(signals.failOpen ?? false, mix).toBe(failOpen)
          expect(errors, mix).toBe(cell[2] + roleErrors + residual[2])
          const interpreted: { failOpen?: boolean } = {}
          const all = [rolesToPolicy(roles), ...policies]
          expect(evaluate(all, request, defaultEffect, combine, undefined, interpreted).allowed, mix).toBe(allowed)
          expect(interpreted.failOpen ?? false, mix).toBe(failOpen)
          mixes++
        }
      }
    }
    expect(mixes).toBe(POLICY_CASES.length ** 2 * ROLE_CASES.length)
  })
})
