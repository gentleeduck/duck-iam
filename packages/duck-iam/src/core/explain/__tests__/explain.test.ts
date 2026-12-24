import { describe, expect, it, vi } from 'vitest'
import type { AccessControl, IamRequest } from '../../types'
import { type Explain, iamEscapeHtml } from '..'
import { explainEvaluation } from '../explain'

describe('iamEscapeHtml', () => {
  it('escapes & < > " \' to HTML entities', () => {
    expect(iamEscapeHtml('a & b')).toBe('a &amp; b')
    expect(iamEscapeHtml('<script>')).toBe('&lt;script&gt;')
    expect(iamEscapeHtml('"x"')).toBe('&quot;x&quot;')
    expect(iamEscapeHtml("o'brien")).toBe('o&#39;brien')
  })

  it('orders replacement so & is escaped first', () => {
    // If `<` were replaced first, &lt; would be re-escaped to &amp;lt;.
    expect(iamEscapeHtml('<&>')).toBe('&lt;&amp;&gt;')
  })

  it('passes through safe strings unchanged', () => {
    expect(iamEscapeHtml('hello world')).toBe('hello world')
    expect(iamEscapeHtml('123 abc')).toBe('123 abc')
  })
})

function makeReq(overrides: Partial<IamRequest.IAccessRequest> = {}): IamRequest.IAccessRequest {
  return {
    subject: {
      id: 'user-1',
      roles: ['editor'],
      attributes: { department: 'engineering' },
    },
    action: 'read',
    resource: { type: 'post', id: 'post-1', attributes: {} },
    ...overrides,
  }
}

const allowReadPolicy: AccessControl.IPolicy = {
  id: 'allow-read',
  name: 'Allow Read',
  algorithm: 'deny-overrides',
  rules: [
    {
      id: 'r1',
      effect: 'allow',
      priority: 10,
      actions: ['read'],
      resources: ['post'],
      conditions: { all: [] },
    },
  ],
}

const denyAllPolicy: AccessControl.IPolicy = {
  id: 'deny-all',
  name: 'Deny All',
  algorithm: 'deny-overrides',
  rules: [
    {
      id: 'r-deny',
      effect: 'deny',
      priority: 100,
      actions: ['*'],
      resources: ['*'],
      conditions: { all: [] },
    },
  ],
}

const subjectInfo = {
  subjectId: 'user-1',
  originalRoles: ['editor'],
  scopedRolesApplied: [],
}

describe('explainEvaluation()', () => {
  it('returns an Explain.IResult with decision, request, subject, policies, summary', () => {
    const result = explainEvaluation([allowReadPolicy], makeReq(), 'deny', subjectInfo)
    expect(result.decision.allowed).toBe(true)
    expect(result.request.action).toBe('read')
    expect(result.request.resourceType).toBe('post')
    expect(result.subject.id).toBe('user-1')
    expect(result.policies).toHaveLength(1)
    expect(result.policies[0]!.policyId).toBe('allow-read')
    expect(typeof result.summary).toBe('string')
    expect(result.summary.length).toBeGreaterThan(0)
  })

  it('correctly reports an allowed decision', () => {
    const result = explainEvaluation([allowReadPolicy], makeReq(), 'deny', subjectInfo)
    expect(result.decision.allowed).toBe(true)
    expect(result.decision.effect).toBe('allow')
  })

  it('correctly reports a denied decision', () => {
    const result = explainEvaluation([denyAllPolicy], makeReq(), 'deny', subjectInfo)
    expect(result.decision.allowed).toBe(false)
    expect(result.decision.effect).toBe('deny')
  })

  it('traces all policies without short-circuiting', () => {
    const result = explainEvaluation([allowReadPolicy, denyAllPolicy], makeReq(), 'deny', subjectInfo)
    expect(result.policies).toHaveLength(2)
    expect(result.policies[0]!.policyId).toBe('allow-read')
    expect(result.policies[1]!.policyId).toBe('deny-all')
  })

  it('traces rule matching details', () => {
    const result = explainEvaluation([allowReadPolicy], makeReq(), 'deny', subjectInfo)
    const policyTrace = result.policies[0]!
    expect(policyTrace.rules).toHaveLength(1)
    const rule = policyTrace.rules[0]!
    expect(rule.ruleId).toBe('r1')
    expect(rule.effect).toBe('allow')
    expect(rule.actionMatch).toBe(true)
    expect(rule.resourceMatch).toBe(true)
    expect(rule.conditionsMet).toBe(true)
    expect(rule.matched).toBe(true)
  })

  it('reports non-matching rules correctly', () => {
    const result = explainEvaluation([allowReadPolicy], makeReq({ action: 'delete' }), 'deny', subjectInfo)
    const rule = result.policies[0]!.rules[0]!
    expect(rule.actionMatch).toBe(false)
    expect(rule.matched).toBe(false)
  })

  it('includes request details', () => {
    const result = explainEvaluation([allowReadPolicy], makeReq({ scope: 'org-1' }), 'deny', subjectInfo)
    expect(result.request.action).toBe('read')
    expect(result.request.resourceType).toBe('post')
    expect(result.request.scope).toBe('org-1')
  })

  it('includes subject details', () => {
    const result = explainEvaluation([allowReadPolicy], makeReq(), 'deny', subjectInfo)
    expect(result.subject.id).toBe('user-1')
    expect(result.subject.roles).toEqual(['editor'])
  })

  it('the summary has a line for the request, the roles, each policy and the result', () => {
    const [read] = allowReadPolicy.rules
    const unmet = { all: [{ field: 'subject.id', operator: 'eq' as const, value: 'nobody' }] }
    const result = explainEvaluation(
      [
        { ...denyAllPolicy, id: 'no-writes', targets: { actions: ['write'] } },
        { ...allowReadPolicy, rules: [read!, { ...read!, conditions: unmet, id: 'r2' }] },
      ],
      makeReq(),
      'deny',
      { ...subjectInfo, originalRoles: ['editor', 'author'] },
    )
    expect(result.summary.split('\n')).toEqual([
      'ALLOWED: "user-1" attempting read on post',
      '  Roles: [editor, author]',
      '  no-writes: not applicable to this request',
      '  allow-read [deny-overrides]: Allowed by rule "r1" (1/2 rules matched)',
      '  Result: Allowed by rule "r1"',
    ])
  })

  it('the summary says why a policy voted as it did, also when no rule decided', () => {
    const [read] = allowReadPolicy.rules
    const is = (operator: string) => ({ all: [{ field: 'subject.id', operator, value: 'nobody' }] })
    const withRules = (id: string, rules: object[]) => ({ ...allowReadPolicy, id, rules }) as AccessControl.IPolicy
    const result = explainEvaluation(
      [
        withRules('unmet', [{ ...read, conditions: is('eq') }]),
        withRules('broken', [read!, { ...read, conditions: is('no-such-operator'), id: 'r2' }]),
      ],
      makeReq(),
      'deny',
      subjectInfo,
    )
    expect(result.summary.split('\n').slice(2)).toEqual([
      '  unmet [deny-overrides]: No matching rules. Defaulted to deny (0/1 rules matched)',
      '  broken [deny-overrides]: Policy evaluation error - defaulted to deny (indeterminate) (1/2 rules matched)',
      '  Result: No matching rules. Defaulted to deny',
    ])
  })

  it('the summary counts every rule that matched, wherever it stands', () => {
    const [read] = allowReadPolicy.rules
    const unmet = { all: [{ field: 'subject.id', operator: 'eq' as const, value: 'nobody' }] }
    const rules = [unmet, undefined, unmet, undefined, undefined].map((conditions, i) => ({
      ...read!,
      id: `r${i}`,
      ...(conditions && { conditions }),
    }))
    const result = explainEvaluation([{ ...allowReadPolicy, rules }], makeReq(), 'deny', subjectInfo)
    expect(result.summary).toContain('(3/5 rules matched)')
  })

  it('the summary of a scoped request names the scope and the roles it added', () => {
    const result = explainEvaluation([denyAllPolicy], makeReq({ scope: 'org-1' }), 'deny', {
      originalRoles: ['editor', 'author'],
      scopedRolesApplied: ['owner', 'admin'],
      subjectId: 'user-1',
    })
    expect(result.summary.split('\n')).toEqual([
      'DENIED: "user-1" attempting read on post [scope: org-1]',
      '  Roles: [editor, author] + scoped: [owner, admin]',
      '  deny-all [deny-overrides]: Denied by rule "r-deny" (1/1 rules matched)',
      '  Result: Denied by rule "r-deny"',
    ])
  })

  it('handles no policies', () => {
    const result = explainEvaluation([], makeReq(), 'deny', subjectInfo)
    expect(result.decision.allowed).toBe(false)
    expect(result.decision.reason).toBe('No policies configured')
    expect(result.policies).toHaveLength(0)
  })

  it('handles no policies with allow default', () => {
    const result = explainEvaluation([], makeReq(), 'allow', subjectInfo, 'and', true)
    expect(result.decision.allowed).toBe(true) // defaultEffect=allow is used when no policies exist
  })

  it('reports policy target mismatches', () => {
    const targetedPolicy: AccessControl.IPolicy = {
      ...allowReadPolicy,
      targets: { actions: ['write'] },
    }
    const result = explainEvaluation([targetedPolicy], makeReq(), 'deny', subjectInfo)
    const pt = result.policies[0]!
    expect(pt.targetMatch).toBe(false)
    expect(pt.rules).toHaveLength(0) // rules not evaluated when targets don't match
  })

  it('includes timing information', () => {
    const now = vi.spyOn(performance, 'now').mockReturnValueOnce(1000).mockReturnValueOnce(1003)
    try {
      const { decision } = explainEvaluation([allowReadPolicy], makeReq(), 'deny', subjectInfo)
      expect(decision.duration).toBe(3)
      expect(decision.timestamp).toBeGreaterThan(0)
    } finally {
      now.mockRestore()
    }
  })

  it('traces conditions inside rules', () => {
    const conditionalPolicy: AccessControl.IPolicy = {
      id: 'conditional',
      name: 'Conditional',
      algorithm: 'deny-overrides',
      rules: [
        {
          id: 'r-cond',
          effect: 'allow',
          priority: 10,
          actions: ['read'],
          resources: ['post'],
          conditions: {
            all: [{ field: 'subject.attributes.department', operator: 'eq', value: 'engineering' }],
          },
        },
      ],
    }
    const result = explainEvaluation([conditionalPolicy], makeReq(), 'deny', subjectInfo)
    const ruleTrace = result.policies[0]!.rules[0]!
    expect(ruleTrace.conditionsMet).toBe(true)
    expect(ruleTrace.conditions.type).toBe('group')
    expect(ruleTrace.conditions.children).toHaveLength(1)
    const child = ruleTrace.conditions.children[0]!
    expect(child.type).toBe('condition')
    expect(child.result).toBe(true)
  })

  it('populates AccessControl.IDecision.rule with the deciding rule on allow', () => {
    const result = explainEvaluation([allowReadPolicy], makeReq(), 'deny', subjectInfo)
    expect(result.decision.rule).toBeDefined()
    expect(result.decision.rule?.id).toBe('r1')
    expect(result.decision.rule?.effect).toBe('allow')
    expect(result.policies[0]!.decidingRule).toBeDefined()
    expect(result.policies[0]!.decidingRule?.id).toBe('r1')
  })

  it('populates AccessControl.IDecision.rule with the deciding rule on deny', () => {
    const result = explainEvaluation([denyAllPolicy], makeReq(), 'deny', subjectInfo)
    expect(result.decision.rule).toBeDefined()
    expect(result.decision.rule?.id).toBe('r-deny')
    expect(result.decision.rule?.effect).toBe('deny')
    expect(result.policies[0]!.decidingRule?.id).toBe('r-deny')
  })

  it('omits AccessControl.IDecision.rule when no rule fires (default-effect path)', () => {
    // No matching rule -> default-effect result; no deciding rule to report.
    const result = explainEvaluation([{ ...allowReadPolicy }], makeReq({ action: 'write' }), 'deny', subjectInfo)
    expect(result.decision.effect).toBe('deny')
    expect(result.decision.rule).toBeUndefined()
  })

  it('AccessControl.IDecision.rule reflects the denying policy when allow + deny chained', () => {
    // AND-combination: deny-all short-circuits, deciding rule must come from that policy.
    const result = explainEvaluation([allowReadPolicy, denyAllPolicy], makeReq(), 'deny', subjectInfo)
    expect(result.decision.allowed).toBe(false)
    expect(result.decision.policy).toBe('deny-all')
    expect(result.decision.rule?.id).toBe('r-deny')
  })

  it('combine="allow-overrides": allowing policy wins despite a denying sibling', () => {
    const result = explainEvaluation(
      [denyAllPolicy, allowReadPolicy],
      makeReq(),
      'deny',
      subjectInfo,
      'allow-overrides',
    )
    expect(result.decision.allowed).toBe(true)
    expect(result.decision.policy).toBe('allow-read')
    expect(result.decision.rule?.id).toBe('r1')
  })

  it('combine="first-applicable": the first applicable policy wins', () => {
    const result = explainEvaluation(
      [allowReadPolicy, denyAllPolicy],
      makeReq(),
      'deny',
      subjectInfo,
      'first-applicable',
    )
    expect(result.decision.allowed).toBe(true)
    expect(result.decision.policy).toBe('allow-read')
  })

  it('combine="first-applicable": falls through to default when no rule fires', () => {
    // Different action so no rules in either policy match.
    const result = explainEvaluation(
      [allowReadPolicy],
      makeReq({ action: 'write' }),
      'deny',
      subjectInfo,
      'first-applicable',
    )
    expect(result.decision.effect).toBe('deny')
    expect(result.decision.rule).toBeUndefined()
  })
})
