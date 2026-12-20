// Set-equal `inherits` must resolve identically: a role first reached near the depth cut must not block a shallower
// path, or adapter row order changes authorization answers.
import { describe, expect, it } from 'vitest'
import { compileTable } from '../../engine/compiled/compiled.compile'
import { lookup } from '../../engine/compiled/compiled.lookup'
import { evaluate } from '../../evaluate/evaluate'
import type { AccessControl } from '../../types'
import { MAX_INHERITANCE_DEPTH, resolveEffectiveRoles, rolesToPolicy } from '../rbac'

const CHAIN = MAX_INHERITANCE_DEPTH - 2

/**
 * `hub` reaches `hinge` via a long chain (depth CHAIN + 1) and directly (depth 1). Only the shallow route leaves
 * room for `hinge`'s three-deep chain, whose tail holds the only permission.
 */
function graph(hubInherits: string[]): AccessControl.IRole[] {
  const roles: AccessControl.IRole[] = [
    { id: 'hub', inherits: hubInherits, name: 'hub', permissions: [] },
    { id: 'hinge', inherits: ['y0'], name: 'hinge', permissions: [] },
    { id: 'y0', inherits: ['y1'], name: 'y0', permissions: [] },
    { id: 'y1', inherits: ['y2'], name: 'y1', permissions: [] },
    { id: 'y2', name: 'y2', permissions: [{ action: 'read', resource: 'secret' }] },
  ]
  for (let i = 0; i < CHAIN; i++) {
    roles.push({
      id: `d${i}`,
      inherits: [i === CHAIN - 1 ? 'hinge' : `d${i + 1}`],
      name: `d${i}`,
      permissions: [],
    })
  }
  return roles
}

const DEEP_FIRST = ['d0', 'hinge']
const SHALLOW_FIRST = ['hinge', 'd0']

describe('inheritance resolution does not depend on the order of `inherits`', () => {
  it('resolveEffectiveRoles returns the same set either way', () => {
    const deep = resolveEffectiveRoles(['hub'], graph(DEEP_FIRST)).sort()
    const shallow = resolveEffectiveRoles(['hub'], graph(SHALLOW_FIRST)).sort()
    expect(deep).toEqual(shallow)
    expect(deep).toContain('y2')
  })

  it('rolesToPolicy emits the deep tail permission either way', () => {
    const rulesFor = (order: string[]) =>
      rolesToPolicy(graph(order)).rules.filter((r) => r.resources.includes('secret')).length
    expect(rulesFor(DEEP_FIRST)).toBe(rulesFor(SHALLOW_FIRST))
    expect(rulesFor(DEEP_FIRST)).toBeGreaterThan(0)
  })

  it('the compiled table grants the deep tail permission either way', () => {
    const allowed = (order: string[]) =>
      lookup(compileTable(graph(order), [], 'and'), 'read', 'secret', {
        action: 'read',
        resource: { attributes: {}, type: 'secret' },
        subject: { attributes: {}, id: 'u', roles: ['hub'] },
      })
    expect(allowed(DEEP_FIRST)).toBe(true)
    expect(allowed(SHALLOW_FIRST)).toBe(true)
  })

  // A chain longer than the cut, with a shortcut into it: every role grants its own resource, and the two evaluators
  // must agree on which of them each role reaches.
  it('the compiled table stops exactly where the interpreter does', () => {
    const roles: AccessControl.IRole[] = Array.from({ length: 50 }, (_, i) => ({
      id: `c${i}`,
      inherits: [...(i < 49 ? [`c${i + 1}`] : []), ...(i === 3 ? ['c30'] : [])],
      name: `c${i}`,
      permissions: [{ action: 'read', resource: `res-${i}` }],
    }))
    const table = compileTable(roles, [], 'and')
    const policy = rolesToPolicy(roles)
    const reaches = (held: number, evaluator: 'table' | 'interpreter') =>
      roles.flatMap((_, i) => {
        const request = {
          action: 'read',
          resource: { attributes: {}, type: `res-${i}` },
          subject: { attributes: {}, id: 'u', roles: [`c${held}`] },
        }
        const allowed =
          evaluator === 'table'
            ? lookup(table, 'read', `res-${i}`, request)
            : evaluate([policy], request, 'deny', 'and').allowed
        return allowed ? [i] : []
      })
    for (let held = 0; held < roles.length; held++) {
      expect(reaches(held, 'table'), `c${held}`).toEqual(reaches(held, 'interpreter'))
    }
    // c10 sees 32 steps down its own chain; c0 reaches the end of it through the shortcut at c3.
    expect(reaches(10, 'table')).toEqual(Array.from({ length: 33 }, (_, i) => i + 10))
    expect(reaches(0, 'table')).toEqual(Array.from({ length: 50 }, (_, i) => i))
  })

  // A re-reached role expands its ancestors again but must not re-emit its own permissions.
  it('does not emit a role reached twice as duplicate permissions', () => {
    const rules = rolesToPolicy(graph(SHALLOW_FIRST)).rules.filter(
      (r) => r.resources.includes('secret') && JSON.stringify(r.conditions).includes('"hub"'),
    )
    expect(rules).toHaveLength(1)
  })

  // Controls: the depth cut must still cut, and a cycle must still terminate.
  it('still drops a chain that is genuinely past the cut from every route', () => {
    const roles: AccessControl.IRole[] = [{ id: 'r0', inherits: ['r1'], name: 'r0', permissions: [] }]
    const overflow = MAX_INHERITANCE_DEPTH + 3
    for (let i = 1; i <= overflow; i++) {
      roles.push({
        id: `r${i}`,
        inherits: i === overflow ? undefined : [`r${i + 1}`],
        name: `r${i}`,
        permissions: i === overflow ? [{ action: 'read', resource: 'secret' }] : [],
      })
    }
    expect(resolveEffectiveRoles(['r0'], roles)).not.toContain(`r${overflow}`)
  })

  it('terminates on a cycle', () => {
    const roles: AccessControl.IRole[] = [
      { id: 'a', inherits: ['b'], name: 'a', permissions: [] },
      { id: 'b', inherits: ['a'], name: 'b', permissions: [{ action: 'read', resource: 'post' }] },
    ]
    expect(resolveEffectiveRoles(['a'], roles).sort()).toEqual(['a', 'b'])
    // One rule for `b`'s own permission, one for `a` inheriting it.
    expect(rolesToPolicy(roles).rules).toHaveLength(2)
  })
})
