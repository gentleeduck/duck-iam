import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamError, metaOf } from '../../errors'
import type { AccessControl } from '../../types'
import { compileTable } from '../compiled/compiled.compile'
import { IamEngine } from '../engine'

describe('compileTable throws IAM_POLICY_COMPILE_FAILED for a shape it cannot walk', () => {
  const rule = (extra: object = {}) => ({
    actions: ['read'],
    effect: 'allow',
    priority: 0,
    resources: ['doc'],
    ...extra,
  })

  // A policy or a rule without an id is named by what there is: nothing, or its place in the list.
  it.each<[string, object, { policyId: string; detail: string }]>([
    ['with no `rules`', { id: 'p' }, { detail: '`rules` is missing or not an array', policyId: 'p' }],
    ['with no `rules` and no id', {}, { detail: '`rules` is missing or not an array', policyId: '<unnamed>' }],
    [
      'with a rule that has no `actions`',
      { id: 'p', rules: [rule({ actions: undefined, id: 'r1' })] },
      { detail: 'rule "r1": `actions` is not an array', policyId: 'p' },
    ],
    [
      'with a second rule that has no `resources` and no id',
      { id: 'p', rules: [rule(), rule({ resources: undefined })] },
      { detail: 'rule at index 1: `resources` is not an array', policyId: 'p' },
    ],
    [
      'with a third rule that is text',
      { id: 'p', rules: [rule(), rule(), 'allow read'] },
      { detail: 'rule at index 2 is not an object', policyId: 'p' },
    ],
  ])('a policy %s', (_label, shape, expected) => {
    const policy = { algorithm: 'deny-overrides', name: 'P', ...shape } as unknown as AccessControl.IPolicy
    try {
      compileTable([], [policy], 'and')
      expect.unreachable()
    } catch (err) {
      const meta = metaOf(err as IamError<'IAM_POLICY_COMPILE_FAILED'>, 'IAM_POLICY_COMPILE_FAILED')
      expect(meta).toEqual(expected)
    }
  })

  // Without an id to name it by, a role is named by its place in the list.
  it.each([
    ['is not an object', null, 'role at index 1 is not an object'],
    ['is text', 'editor', 'role at index 1 is not an object'],
    ['has no id and no permissions', {}, 'role at index 1: `permissions` is not an array'],
    [
      'has text for its second permission',
      { id: 'r', permissions: [{ action: 'read', resource: 'doc' }, 'read:doc'] },
      'role "r": permission at index 1 is not an object',
    ],
  ])('a role that %s', (_label, role, detail) => {
    const good: AccessControl.IRole = { id: 'r', name: 'R', permissions: [] }
    try {
      compileTable([good, role as unknown as AccessControl.IRole], [], 'and')
      expect.unreachable()
    } catch (err) {
      const meta = metaOf(err as IamError<'IAM_POLICY_COMPILE_FAILED'>, 'IAM_POLICY_COMPILE_FAILED')
      expect(meta).toEqual({ detail, policyId: '__rbac__' })
    }
  })
})

describe('IamEngine: IAM_POLICY_COMPILE_FAILED reaches onPolicyError, still typed, then fails closed', () => {
  it('carries a real IamError and the policy id to the hook, and denies rather than rejecting can()', async () => {
    // `can()` never rejects (its own doc comment: "an invalid subjectId or a failed subject load returns false,
    // never a rejection"), so a compile failure is exactly the fail-closed path onError/onPolicyError exist for.
    const policy = { id: 'bad', name: 'Bad', algorithm: 'deny-overrides' } as unknown as AccessControl.IPolicy
    const adapter = new IamMemoryAdapter({ roles: [], policies: [policy], assignments: {}, attributes: {} })
    let reportedErr: Error | undefined
    let reportedId: string | undefined
    const engine = new IamEngine({
      adapter,
      defaultEffect: 'deny',
      mode: 'production',
      hooks: { onPolicyError: (err, policyId) => ((reportedErr = err), (reportedId = policyId)) },
    })
    expect(await engine.can('anyone', 'read', { type: 'doc', attributes: {} })).toBe(false)
    expect(reportedErr).toBeInstanceOf(IamError)
    expect(metaOf(reportedErr as IamError<'IAM_POLICY_COMPILE_FAILED'>, 'IAM_POLICY_COMPILE_FAILED').policyId).toBe(
      'bad',
    )
    expect(reportedId).toBe('bad')
  })
})
