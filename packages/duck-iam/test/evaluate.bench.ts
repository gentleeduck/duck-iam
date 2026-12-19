/** biome-ignore-all lint/style/noNonNullAssertion: every index is in range for the lists built here. */
/**
 * The interpreter on its own: one policy object, with no engine and no adapter around it.
 *
 *   bun run bench evaluate
 *
 * A call is too short to time on its own, so a sample is `CALLS` of them: a mean of 0.01ms is 100ns a call. Calls are
 * timed on the built package, because Vitest turns every import inside `src` into a getter call. `bun run bench`
 * builds it first.
 */
import { type AccessControl, type IamRequest, iamEvaluatePolicyFast, iamIndexPolicy } from '@gentleduck/iam'
import { test } from 'vitest'

const CALLS = 100
const ACTIONS = ['read', 'create', 'update', 'delete', 'manage']
const RESOURCES = ['post', 'comment', 'user', 'org', 'org:project']
const ACTIVE: AccessControl.IConditionGroup = {
  all: [{ field: 'subject.attributes.status', operator: 'eq', value: 'active' }],
}

/** A fifth of the rules are about the request below. One in seven denies. */
function policyOf(rules: number, conditions: AccessControl.IConditionGroup = { all: [] }): AccessControl.IPolicy {
  return {
    algorithm: 'deny-overrides',
    id: 'p',
    name: 'P',
    rules: Array.from({ length: rules }, (_, i) => ({
      actions: [ACTIONS[i % ACTIONS.length]!],
      conditions,
      effect: i % 7 === 0 ? 'deny' : 'allow',
      id: `r${i}`,
      priority: i % 20,
      resources: [RESOURCES[i % RESOURCES.length]!],
    })),
  }
}

const request: IamRequest.IAccessRequest = {
  action: 'read',
  resource: { attributes: {}, type: 'post' },
  subject: { attributes: { status: 'active' }, id: 'u1', roles: ['editor'] },
}

test('iamEvaluatePolicyFast()', async ({ bench }) => {
  const policies = {
    '5 rules': policyOf(5),
    '50 rules': policyOf(50),
    '500 rules': policyOf(500),
    '50 rules, each with a condition': policyOf(50, ACTIVE),
  }
  await bench.compare(
    ...Object.entries(policies).map(([name, policy]) =>
      bench(name, () => {
        for (let i = 0; i < CALLS; i++) iamEvaluatePolicyFast(policy, request)
      }),
    ),
  )
})

// The index is kept per policy object, so a new object is what a reload from the adapter hands over.
test('iamIndexPolicy(), the first time a policy is seen', async ({ bench }) => {
  const { rules, ...rest } = policyOf(100)
  await bench('100 rules', () => {
    iamIndexPolicy({ ...rest, rules: [...rules] })
  }).run()
})
