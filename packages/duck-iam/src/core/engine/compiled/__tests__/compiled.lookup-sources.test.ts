import { describe, expect, it } from 'vitest'
import type { AccessControl, IamRequest } from '../../../types'
import { compileTable } from '../compiled.compile'
import { lookup } from '../compiled.lookup'

// Each test flips under a named mutant of `compiled.lookup.ts`: skipping `rbacWildcard`,
// `targetRoles.some` -> `.every`, `granted` -> `false`, or the flat policies' vote -> `null`.
function req(subjectRoles: readonly string[], action: string, resource: string): IamRequest.IAccessRequest {
  return {
    action,
    environment: {},
    resource: { attributes: {}, type: resource },
    subject: { attributes: {}, id: 'u1', roles: [...subjectRoles] },
  }
}

describe('a wildcarded role permission grants only through `rbacWildcard`', () => {
  const wildcardRole: AccessControl.IRole = {
    id: 'super',
    name: 'Super',
    permissions: [{ action: '*', resource: 'post' }],
  }
  const table = compileTable([wildcardRole], [], 'and')

  // Premise: the other two RBAC sources cannot answer, so the grants below must come from `rbacWildcard`.
  it('is not reachable through the grant mask or the per-cell groups', () => {
    expect(table.rbacWildcard.at(0, 'read')?.has('post')).toBe(true)
    const a = table.actionId.get('read')
    const r = table.resourceId.get('post')
    const idx = a !== undefined && r !== undefined ? a * table.nResources + r : undefined
    expect(idx === undefined || table.allowRow[idx] === -1).toBe(true)
    expect(idx === undefined || table.rbacDynamic[idx] === undefined).toBe(true)
  })

  it('grants the action the wildcard covers', () => {
    expect(lookup(table, 'read', 'post', req(['super'], 'read', 'post'), 'deny')).toBe(true)
  })

  it('grants a second, unrelated action under the same wildcard', () => {
    expect(lookup(table, 'delete', 'post', req(['super'], 'delete', 'post'), 'deny')).toBe(true)
  })

  it('does not grant a resource the permission does not name', () => {
    expect(lookup(table, 'read', 'comment', req(['super'], 'read', 'comment'), 'deny')).toBe(false)
  })

  it('does not grant a subject that does not hold the role', () => {
    expect(lookup(table, 'read', 'post', req([], 'read', 'post'), 'deny')).toBe(false)
  })
})

describe('a policy targeting two roles votes for a subject holding either one', () => {
  const roles: AccessControl.IRole[] = [
    { id: 'a', name: 'A', permissions: [{ action: 'read', resource: 'post' }] },
    { id: 'b', name: 'B', permissions: [{ action: 'read', resource: 'post' }] },
  ]
  // Literal actions and resources, so this compiles into a cell group carrying
  // `targetRoles` rather than staying residual.
  const twoRoleDeny: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'p-two-roles',
    name: 'two roles',
    rules: [{ actions: ['read'], conditions: { all: [] }, effect: 'deny', id: 'r', priority: 1, resources: ['post'] }],
    targets: { roles: ['a', 'b'] },
  }
  const table = compileTable(roles, [twoRoleDeny], 'and')

  // Under `.every` the group stops voting for a subject holding a strict
  // subset, the RBAC allow is then the only vote, and the deny disappears.
  it.each(['a', 'b'])('denies a subject holding only %s', (role) => {
    expect(lookup(table, 'read', 'post', req([role], 'read', 'post'), 'deny')).toBe(false)
  })

  it('denies a subject holding both', () => {
    expect(lookup(table, 'read', 'post', req(['a', 'b'], 'read', 'post'), 'deny')).toBe(false)
  })

  // Control: the RBAC allow is real, so the denies above come from the policy.
  it('control: the same request allows once the policy is gone', () => {
    const without = compileTable(roles, [], 'and')
    expect(lookup(without, 'read', 'post', req(['a'], 'read', 'post'), 'deny')).toBe(true)
  })

  // Control: a subject holding neither role is outside the targets, so `.some` is not "always vote".
  it('control: a subject holding neither role gets no vote from it', () => {
    const roleC: AccessControl.IRole = { id: 'c', name: 'C', permissions: [{ action: 'read', resource: 'post' }] }
    const withC = compileTable([...roles, roleC], [twoRoleDeny], 'and')
    expect(lookup(withC, 'read', 'post', req(['c'], 'read', 'post'), 'deny')).toBe(true)
  })
})

describe('"some role grants this, just not yours" is a vote, not silence', () => {
  const roles: AccessControl.IRole[] = [
    { id: 'editor', name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] },
  ]
  const abacAllow: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'p-allow',
    name: 'allow',
    rules: [{ actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'r', priority: 1, resources: ['post'] }],
  }
  const table = compileTable(roles, [abacAllow], 'and')

  // RBAC must vote `defaultEffect` here; if it abstained, the ABAC allow would grant a roleless subject.
  it('denies a roleless subject even though an ABAC policy allows', () => {
    expect(lookup(table, 'read', 'post', req([], 'read', 'post'), 'deny')).toBe(false)
  })

  it('control: the subject holding the role is allowed', () => {
    expect(lookup(table, 'read', 'post', req(['editor'], 'read', 'post'), 'deny')).toBe(true)
  })

  // No wildcard covers `post` here; answering for the wildcards alone would drop the deny.
  it('a wildcard grant on another resource does not silence the vote', () => {
    const withWildcard: AccessControl.IRole[] = [
      ...roles,
      { id: 'super', name: 'Super', permissions: [{ action: '*', resource: 'comment' }] },
    ]
    const t = compileTable(withWildcard, [abacAllow], 'and')
    expect(lookup(t, 'read', 'post', req([], 'read', 'post'), 'deny')).toBe(false)
  })

  it.each([
    ['*', '*'],
    ['*', 'post'],
    ['read', '*'],
  ])('a wildcard grant others hold (%s on %s) is a vote too', (action, resource) => {
    const t = compileTable([{ id: 'super', name: 'Super', permissions: [{ action, resource }] }], [abacAllow], 'and')
    expect(lookup(t, 'read', 'post', req([], 'read', 'post'), 'deny')).toBe(false)
    expect(lookup(t, 'read', 'post', req(['super'], 'read', 'post'), 'deny')).toBe(true)
  })

  // Control: at a cell no role mentions, RBAC abstains and the ABAC vote stands alone.
  it('control: RBAC abstains at a cell no role grants', () => {
    const abacOnly: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'p-comment',
      name: 'comment',
      rules: [
        { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'r', priority: 1, resources: ['comment'] },
      ],
    }
    const t = compileTable(roles, [abacOnly], 'and')
    expect(lookup(t, 'read', 'comment', req([], 'read', 'comment'), 'deny')).toBe(true)
  })
})

describe('the ABAC flat source is consulted', () => {
  it('a flat policy is the only thing granting this request', () => {
    const abacAllow: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'p',
      name: 'p',
      rules: [
        { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'r', priority: 1, resources: ['post'] },
      ],
    }
    const table = compileTable([], [abacAllow], 'and')
    expect(lookup(table, 'read', 'post', req([], 'read', 'post'), 'deny')).toBe(true)
  })
})
