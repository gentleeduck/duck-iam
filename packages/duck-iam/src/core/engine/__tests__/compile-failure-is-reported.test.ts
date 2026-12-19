import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { type IamError, metaOf } from '../../errors'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'

// A table that cannot be compiled fails closed and is reported.
const rolesOf = (n: number): AccessControl.IRole[] =>
  Array.from({ length: n }, (_, i) => ({
    id: `role-${i}`,
    name: `Role ${i}`,
    permissions: [{ action: 'read', resource: 'post' }],
  }))

const spyError = () => vi.spyOn(console, 'error').mockImplementation(() => {})

describe('a compile failure fails closed and is reported', () => {
  // `rules` missing: impossible by type but possible from a stored row, which is what the cast manufactures.
  const malformed = (): AccessControl.IPolicy[] => [
    { algorithm: 'deny-overrides', id: 'bad', name: 'bad' } as unknown as AccessControl.IPolicy,
  ]

  const brokenEngine = (hooks?: { onPolicyError?: (err: Error, policyId: string) => void }) =>
    new IamEngine({
      adapter: new IamMemoryAdapter({ assignments: { u1: ['role-0'] }, policies: malformed(), roles: rolesOf(1) }),
      hooks,
      mode: 'production',
    })

  it('denies rather than falling back to the interpreter', async () => {
    const error = spyError()
    try {
      expect(await brokenEngine().can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
    } finally {
      error.mockRestore()
    }
  })

  it('names the offending policy through onPolicyError', async () => {
    const error = spyError()
    const seen: Array<{ id: string; err: Error }> = []
    try {
      await brokenEngine({ onPolicyError: (err, id) => seen.push({ id, err }) }).can('u1', 'read', {
        attributes: {},
        type: 'post',
      })
      expect(seen).toHaveLength(1)
      expect(seen[0]?.id).toBe('bad')
      expect(metaOf(seen[0]?.err as IamError<'IAM_POLICY_COMPILE_FAILED'>, 'IAM_POLICY_COMPILE_FAILED').detail).toBe(
        '`rules` is missing or not an array',
      )
    } finally {
      error.mockRestore()
    }
  })

  it.each([
    [
      'a rule with no `actions`',
      { conditions: { all: [] }, effect: 'allow', id: 'r1', priority: 0, resources: ['post'] },
      'rule "r1": `actions` is not an array',
    ],
    [
      'a rule with no `resources`',
      { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'r1', priority: 0 },
      'rule "r1": `resources` is not an array',
    ],
    ['a rule that is not an object at all', null, 'rule at index 0 is not an object'],
  ])('names the policy and the rule for %s', async (_label, rule, expected) => {
    const error = spyError()
    const seen: Array<{ id: string; err: Error }> = []
    try {
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({
          assignments: { u1: ['role-0'] },
          policies: [
            { algorithm: 'deny-overrides', id: 'bad', name: 'bad', rules: [rule] } as unknown as AccessControl.IPolicy,
          ],
          roles: rolesOf(1),
        }),
        hooks: {
          onPolicyError: (err, id) => {
            seen.push({ id, err })
          },
        },
        mode: 'production',
      })
      expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
      expect(seen[0]?.id).toBe('bad')
      expect(metaOf(seen[0]?.err as IamError<'IAM_POLICY_COMPILE_FAILED'>, 'IAM_POLICY_COMPILE_FAILED').detail).toBe(
        expected,
      )
    } finally {
      error.mockRestore()
    }
  })

  it('does not let a throwing onPolicyError hook replace the deny', async () => {
    const error = spyError()
    try {
      const engine = brokenEngine({
        onPolicyError: () => {
          throw new Error('operator hook is buggy')
        },
      })
      expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
    } finally {
      error.mockRestore()
    }
  })
})
