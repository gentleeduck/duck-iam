import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { type IamError, metaOf, throwIamError } from '../../errors'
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

  it.each([
    ['no `permissions`', {}, 'role "bad": `permissions` is not an array'],
    ['text for `inherits`', { inherits: 'role-0', permissions: [] }, 'role "bad": `inherits` is not an array'],
    [
      'a parent that is a list',
      { inherits: ['role-0', ['role-0']], permissions: [] },
      'role "bad": `inherits[1]` is not a string',
    ],
    [
      'a permission that is not an object',
      { permissions: [null] },
      'role "bad": permission at index 0 is not an object',
    ],
    [
      'a permission with no `action`',
      { permissions: [{ action: 'read', resource: 'post' }, { resource: 'post' }] },
      'role "bad": permission at index 1: `action` is not a string',
    ],
    [
      'a permission whose `resource` is a number',
      { permissions: [{ action: 'read', resource: 7 }] },
      'role "bad": permission at index 0: `resource` is not a string',
    ],
  ])('names the role for %s', async (_label, shape, expected) => {
    const error = spyError()
    const seen: Array<{ id: string; err: Error }> = []
    try {
      const bad = { id: 'bad', name: 'bad', ...shape } as unknown as AccessControl.IRole
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({ assignments: { u1: ['role-0'] }, policies: [], roles: [...rolesOf(1), bad] }),
        hooks: {
          onPolicyError: (err, id) => {
            seen.push({ id, err })
          },
        },
        mode: 'production',
      })
      expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
      // Roles are one generated policy to a hook, whichever of them is at fault.
      expect(seen[0]?.id).toBe('__rbac__')
      expect(metaOf(seen[0]?.err as IamError<'IAM_POLICY_COMPILE_FAILED'>, 'IAM_POLICY_COMPILE_FAILED').detail).toBe(
        expected,
      )
    } finally {
      error.mockRestore()
    }
  })

  const CANNOT_BUILD =
    '[@gentleduck/iam:engine] the compiled table could not be built; every request will be denied until this is fixed. '

  it.each<[kind: string, stored: { policies?: unknown[]; roles?: unknown[] }, why: string]>([
    ['policy', { policies: malformed() }, 'Policy "bad": `rules` is missing or not an array'],
    ['policy that is `null`', { policies: [null] }, 'Policy "<unnamed>": policy at index 0 is not an object'],
    [
      'policy with text for `targets.actions`',
      { policies: [{ algorithm: 'deny-overrides', id: 'bad', name: 'bad', rules: [], targets: { actions: 'read' } }] },
      'Policy "bad": `targets.actions` is not an array',
    ],
    [
      'role',
      { roles: [...rolesOf(1), { id: 'bad', name: 'bad' }] },
      'Policy "__rbac__": role "bad": `permissions` is not an array',
    ],
    ['role that is `null`', { roles: [...rolesOf(1), null] }, 'Policy "__rbac__": role at index 1 is not an object'],
  ])('prints one line for a broken %s when no onPolicyError is set', async (_kind, stored, why) => {
    const error = spyError()
    try {
      const adapter = new IamMemoryAdapter({ assignments: { u1: ['role-0'] }, roles: rolesOf(1) })
      adapter.listPolicies = async () => (stored.policies ?? []) as AccessControl.IPolicy[]
      adapter.listRoles = async () => (stored.roles ?? rolesOf(1)) as AccessControl.IRole[]
      const engine = new IamEngine({ adapter, mode: 'production' })
      expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
      expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
      expect(error.mock.calls).toEqual([[CANNOT_BUILD + why]])
    } finally {
      error.mockRestore()
    }
  })

  it.each([
    [
      'an error without a code',
      () => {
        throw new Error('row is gone')
      },
      'row is gone',
    ],
    [
      'an error with another code',
      () => throwIamError('IAM_VALIDATION_FAILED', { issues: [], kind: 'role' }),
      'IAM_VALIDATION_FAILED',
    ],
  ])('prints %s itself, as no policy can be named to onPolicyError', async (_name, read, why) => {
    const error = spyError()
    const onPolicyError = vi.fn()
    try {
      const adapter = new IamMemoryAdapter({ assignments: { u1: ['role-0'] }, roles: rolesOf(1) })
      adapter.listRoles = async () => [
        {
          id: 'role-0',
          name: 'Role 0',
          get permissions() {
            return read()
          },
        },
      ]
      const engine = new IamEngine({ adapter, hooks: { onPolicyError }, mode: 'production' })
      expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
      expect(error.mock.calls).toEqual([[CANNOT_BUILD + why]])
      expect(onPolicyError).not.toHaveBeenCalled()
    } finally {
      error.mockRestore()
    }
  })

  it('prints again when a table that was repaired breaks again', async () => {
    const error = spyError()
    try {
      const adapter = new IamMemoryAdapter({ assignments: { u1: ['role-0'] }, policies: [], roles: rolesOf(1) })
      const engine = new IamEngine({ adapter, mode: 'production' })
      const answers: boolean[] = []
      for (const policies of [malformed(), [], malformed()]) {
        adapter.listPolicies = async () => policies
        engine.cache.invalidate()
        answers.push(await engine.can('u1', 'read', { attributes: {}, type: 'post' }))
      }
      expect(answers).toEqual([false, true, false])
      expect(error).toHaveBeenCalledTimes(2)
    } finally {
      error.mockRestore()
    }
  })

  it('prints nothing when onPolicyError hears about it', async () => {
    const error = spyError()
    try {
      await brokenEngine({ onPolicyError: () => {} }).can('u1', 'read', { attributes: {}, type: 'post' })
      expect(error).not.toHaveBeenCalled()
    } finally {
      error.mockRestore()
    }
  })

  it.each(
    (['production', 'development'] as const).flatMap((mode) => [
      { mode, row: { id: 'bad', name: 'bad' } },
      { mode, row: null },
    ]),
  )('$mode: permissions() reports it once and denies every check: a role that is $row', async ({ mode, row }) => {
    const errors: Error[] = []
    const policyErrors: Error[] = []
    const denies: unknown[] = []
    const adapter = new IamMemoryAdapter({ assignments: { u1: ['role-0'] }, roles: rolesOf(1) })
    adapter.listRoles = async () => [...rolesOf(1), row as unknown as AccessControl.IRole]
    const engine = new IamEngine({
      adapter,
      hooks: {
        onDeny: (_req, decision) => {
          denies.push(decision.failure)
        },
        onError: (err) => {
          errors.push(err)
        },
        onPolicyError: (err) => {
          policyErrors.push(err)
        },
      },
      mode,
    })
    const checks = ['post', 'page', 'file'].map((resource) => ({ action: 'read', resource }))
    expect(Object.values(await engine.permissions('u1', checks))).toEqual([false, false, false])
    expect(errors.map((err) => (err as IamError).code)).toEqual(['IAM_POLICY_COMPILE_FAILED'])
    expect(policyErrors).toEqual(errors)
    expect(denies).toEqual(['evaluation', 'evaluation', 'evaluation'])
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
