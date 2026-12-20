import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../engine/engine'
import { type IamError, metaOf } from '../../errors'
import type { AccessControl } from '../../types'
import { validatePolicy } from '../../validate'

// An unknown algorithm from an unvalidated row must deny in both modes.
// The deny sits on a different cell: on the queried cell the modes would agree for an unrelated reason.
const allowRead: AccessControl.IRule = {
  id: 'r-allow',
  effect: 'allow',
  priority: 1,
  actions: ['read'],
  resources: ['doc'],
  conditions: { all: [] },
}
const denyElsewhere: AccessControl.IRule = {
  id: 'r-deny',
  effect: 'deny',
  priority: 10,
  actions: ['delete'],
  resources: ['secret'],
  conditions: { all: [] },
}

function policyWith(algorithm: unknown, rules: AccessControl.IRule[]): AccessControl.IPolicy {
  // Through JSON, the way an adapter row arrives - `algorithm` is typed as a
  // union, and a literal would not compile.
  return JSON.parse(JSON.stringify({ id: 'p-bogus', name: 'bogus', algorithm, rules }))
}

const bogus = policyWith('deny-overides', [allowRead, denyElsewhere]) // one letter short

function engineFor<TMode extends 'development' | 'production'>(
  mode: TMode,
  policy: AccessControl.IPolicy,
  onPolicyError?: (err: Error) => void,
) {
  const adapter = new IamMemoryAdapter({
    roles: [],
    policies: [policy],
    assignments: { u1: [] },
    attributes: { u1: {} },
  })
  return new IamEngine<string, string, string, string, TMode>({
    adapter,
    defaultEffect: 'deny',
    hooks: { onPolicyError },
    mode,
  })
}

describe('a policy with an unrecognised combining algorithm', () => {
  it('is rejected by validatePolicy', () => {
    const result = validatePolicy(bogus)
    expect(result.valid).toBe(false)
    expect(result.issues.map((i) => i.code)).toContain('INVALID_ALGORITHM')
  })

  it.each(['development', 'production'] as const)('denies in %s mode - flat cell', async (mode) => {
    expect(await engineFor(mode, bogus).can('u1', 'read', { type: 'doc', attributes: {} })).toBe(false)
  })

  // The residual path reaches `evaluatePolicyFast`, which must refuse the unknown algorithm too.
  it.each(['development', 'production'] as const)('denies in %s mode - residual path', async (mode) => {
    const wild = policyWith('deny-overides', [{ ...allowRead, actions: ['*'] }, denyElsewhere])
    expect(await engineFor(mode, wild).can('u1', 'read', { type: 'doc', attributes: {} })).toBe(false)
  })

  // Control: with a real algorithm the request is allowed, so the denials above are not "everything denies".
  it('allows in both modes once the algorithm names a real combiner', async () => {
    const fixed = policyWith('deny-overrides', [allowRead, denyElsewhere])
    for (const mode of ['development', 'production'] as const) {
      expect(await engineFor(mode, fixed).can('u1', 'read', { type: 'doc', attributes: {} })).toBe(true)
    }
  })
})

// As a property name a list of one turns into the text in it, so the table of algorithms finds `deny-overrides` while
// every comparison with that name says it is another one, and the deny then loses to an allow of higher priority.
describe('a combining algorithm stored as a list', () => {
  const doc = { attributes: {}, type: 'doc' }
  const denyRead: AccessControl.IRule = { ...denyElsewhere, actions: ['read'], priority: 1, resources: ['doc'] }
  const CASES: [where: string, rules: AccessControl.IRule[]][] = [
    ['beside a deny on the same request', [{ ...allowRead, actions: ['*'], priority: 10 }, denyRead]],
    ['beside a deny on another one', [{ ...allowRead, actions: ['*'] }, denyElsewhere]],
    ['with no deny at all', [allowRead]],
    ['with no deny at all, on a wildcard', [{ ...allowRead, actions: ['*'] }]],
  ]

  it.each(CASES)('denies and is reported, %s', async (_where, rules) => {
    for (const mode of ['development', 'production'] as const) {
      const seen: Error[] = []
      const engine = engineFor(mode, policyWith(['deny-overrides'], rules), (err) => void seen.push(err))
      expect(await engine.can('u1', 'read', doc)).toBe(false)
      expect(seen).toHaveLength(1)
      const meta = metaOf(seen[0] as IamError<'IAM_EVALUATE_ALGORITHM_UNKNOWN'>, 'IAM_EVALUATE_ALGORITHM_UNKNOWN')
      expect(meta).toEqual({ algorithm: '["deny-overrides"]', policyId: 'p-bogus' })
    }
  })

  it.each(CASES)('explain() says so, %s', async (_where, rules) => {
    const explained = await engineFor('development', policyWith(['deny-overrides'], rules)).explain('u1', 'read', doc)
    expect(explained.decision.allowed).toBe(false)
    expect(explained.decision.reason).toContain('unknown combining algorithm "["deny-overrides"]"')
  })

  // Control: the algorithm as text allows where no deny is about the request.
  it('allows as text, unless a deny is about the request', async () => {
    const verdicts: boolean[] = []
    for (const [, rules] of CASES) {
      verdicts.push(await engineFor('production', policyWith('deny-overrides', rules)).can('u1', 'read', doc))
    }
    expect(verdicts).toEqual([false, true, true, true])
  })
})
