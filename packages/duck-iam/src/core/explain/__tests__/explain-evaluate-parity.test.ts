import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../engine'
import { evaluate } from '../../evaluate/evaluate'
import { iamEvaluate } from '../../evaluate/evaluate.public'
import type { AccessControl, IamRequest } from '../../types'
import { explainEvaluation } from '../explain'
import type { Explain } from '../explain.types'

// `explainEvaluation` recomputes the cross-policy combine rather than calling `evaluate`, so only a test keeps the
// two in agreement; a drift shows an operator the opposite of what the engine decided.
const subjectInfo: Explain.ISubjectInfo = {
  subjectId: 'u1',
  originalRoles: [],
  scopedRolesApplied: [],
}

const request: IamRequest.IAccessRequest = {
  subject: { id: 'u1', roles: [], attributes: { status: 'suspended' } },
  action: 'delete',
  resource: { type: 'org', attributes: {} },
  environment: {},
}

/** Applicable for this action/resource, but its condition is false. */
const conditionFalse: AccessControl.IPolicy = {
  id: 'p-condition-false',
  name: 'condition false',
  algorithm: 'deny-overrides',
  rules: [
    {
      id: 'r-deny',
      effect: 'deny',
      priority: 0,
      actions: ['*'],
      resources: ['org'],
      conditions: { all: [{ field: 'subject.attributes.status', operator: 'eq', value: 'pending' }] },
    },
  ],
}

const allowAll: AccessControl.IPolicy = {
  id: 'p-allow',
  name: 'allow',
  algorithm: 'first-match',
  rules: [
    { id: 'r-allow', effect: 'allow', priority: -1, actions: ['*'], resources: ['org'], conditions: { all: [] } },
  ],
}

const otherAction: AccessControl.IPolicy = {
  id: 'p-other',
  name: 'other action',
  algorithm: 'first-match',
  rules: [
    { id: 'r-w', effect: 'allow', priority: 1, actions: ['write'], resources: ['post'], conditions: { all: [] } },
  ],
}

const SETS: ReadonlyArray<readonly [string, AccessControl.IPolicy[]]> = [
  ['a policy voting its default, then an allow', [conditionFalse, allowAll]],
  ['an allow, then a policy voting its default', [allowAll, conditionFalse]],
  ['a NotApplicable policy, then an allow', [otherAction, allowAll]],
  ['a NotApplicable policy, then a policy voting its default', [otherAction, conditionFalse]],
  ['only NotApplicable policies', [otherAction]],
]

const COMBINES: AccessControl.PolicyCombine[] = ['first-applicable', 'and', 'allow-overrides']

// Applicability is not specific to `first-applicable` - evaluate also requires a rule shaped for the request - so
// every combine mode is covered.
describe.each(COMBINES)('explain and evaluate agree under combine=%s', (combine) => {
  describe.each(SETS)('%s', (_label, policies) => {
    it.each(['deny', 'allow'] as const)('under defaultEffect %s', (defaultEffect) => {
      const explained = explainEvaluation(policies, request, defaultEffect, subjectInfo, combine, true)
      const evaluated = evaluate(policies, request, defaultEffect, combine)
      expect(explained.decision.allowed).toBe(evaluated.allowed)
      expect(explained.decision.policy).toBe(evaluated.policy)
    })
  })
})

// Several rules can decide alike; the one named is what an operator goes and edits.
describe('explain and evaluate name the same rule', () => {
  const PRIORITIES = [0, 1, 1]
  const EFFECTS = ['allow', 'deny'] as const

  it.each(['deny-overrides', 'allow-overrides', 'first-match', 'highest-priority'] as const)('%s', (algorithm) => {
    // Every choice of effect and priority for three rules, the middle one sometimes off.
    for (let mask = 0; mask < 8; mask++) {
      for (let shift = 0; shift < 3; shift++) {
        for (const met of [true, false]) {
          const rules = [0, 1, 2].map(
            (i): AccessControl.IRule => ({
              actions: ['delete'],
              conditions:
                i === 1 && !met ? { all: [{ field: 'subject.id', operator: 'eq', value: 'nobody' }] } : { all: [] },
              effect: EFFECTS[(mask >> i) & 1] ?? 'deny',
              id: `r${i}`,
              priority: PRIORITIES[(i + shift) % 3] ?? 0,
              resources: ['org'],
            }),
          )
          const policy: AccessControl.IPolicy = { algorithm, id: 'p', name: 'p', rules }
          const { decision } = explainEvaluation([policy], request, 'deny', subjectInfo)
          const evaluated = evaluate([policy], request, 'deny')
          expect(decision.rule, JSON.stringify(rules)).toBe(evaluated.rule)
          expect(decision.reason).toBe(evaluated.reason)
        }
      }
    }
  })

  it('the one that matched, when two rules share an id', () => {
    const rule = allowAll.rules[0]
    if (rule === undefined) throw new Error('no rule')
    const other = { ...rule, actions: ['write'] }
    const policy = { ...allowAll, rules: [other, rule] }
    const { decision } = explainEvaluation([policy], request, 'deny', subjectInfo)
    expect(decision.rule).toBe(rule)
    expect(evaluate([policy], request, 'deny').rule).toBe(rule)
  })
})

// A list built by index with a slot never filled. Every path reads it the same way, as no list of values: a hole
// holds none. `can()` used to skip the hole and allow, while `explain()`, and the same engine with a beforeEvaluate
// hook, read the copy, which holds `undefined` there, and denied.
describe('a list with a hole gets one answer on every path', () => {
  const policies: AccessControl.IPolicy[] = [
    {
      algorithm: 'deny-overrides',
      id: 'public-only',
      name: 'public-only',
      rules: [
        {
          actions: ['read'],
          conditions: { all: [{ field: 'resource.attributes.labels', operator: 'subset_of', value: ['public'] }] },
          effect: 'allow',
          id: 'read-public',
          priority: 0,
          resources: ['doc'],
        },
      ],
    },
    {
      algorithm: 'deny-overrides',
      id: 'deny-unless-public',
      name: 'deny-unless-public',
      rules: [
        {
          actions: ['read'],
          conditions: { none: [{ field: 'resource.attributes.labels', operator: 'subset_of', value: ['public'] }] },
          effect: 'deny',
          id: 'deny',
          priority: 0,
          resources: ['file'],
        },
        { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'allow', priority: 0, resources: ['file'] },
      ],
    },
  ]
  const seed = () =>
    new IamMemoryAdapter({
      assignments: { u1: ['member'] },
      policies,
      roles: [{ id: 'member', name: 'Member', permissions: [] }],
    })

  it.each(['doc', 'file'])('on a %s', async (type) => {
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    const labels: string[] = []
    labels[1] = 'public'
    const resource = () => ({ attributes: { labels }, id: 'x', type })
    const prod = new IamEngine({ adapter: seed(), mode: 'production' })
    const hooked = new IamEngine({ adapter: seed(), hooks: { beforeEvaluate: (req) => req }, mode: 'production' })
    const dev = new IamEngine({ adapter: seed(), mode: 'development' })
    const answers = {
      can: await prod.can('u1', 'read', resource()),
      devCan: await dev.can('u1', 'read', resource()),
      explain: (await dev.explain('u1', 'read', resource())).decision.allowed,
      hooked: await hooked.can('u1', 'read', resource()),
      iamEvaluate: iamEvaluate(policies, {
        action: 'read',
        resource: resource(),
        subject: { attributes: {}, id: 'u1', roles: ['member'] },
      }).allowed,
    }
    expect(answers).toEqual({ can: false, devCan: false, explain: false, hooked: false, iamEvaluate: false })
    vi.restoreAllMocks()
  })
})
