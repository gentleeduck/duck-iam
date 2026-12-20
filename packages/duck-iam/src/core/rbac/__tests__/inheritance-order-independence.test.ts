// Set-equal `inherits` must resolve identically: a role first reached near the depth cut must not block a shallower
// path, or adapter row order changes authorization answers.
import { describe, expect, it } from 'vitest'
import { mulberry32 } from '../../../test/mulberry32'
import { compileTable } from '../../engine/compiled/compiled.compile'
import { lookup } from '../../engine/compiled/compiled.lookup'
import { hasIamErrorCode } from '../../errors'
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

  // SECURITY: the whole list or a refusal, never a part of it. Told apart here by a walk that has no limit.
  it('never returns a list that leaves out an inherited role', () => {
    const seen = { complete: 0, refused: 0 }
    for (let seed = 1; seed <= 400; seed++) {
      const rng = mulberry32(seed)
      const size = 30 + Math.floor(rng() * 40)
      const any = () => Math.floor(rng() * size)
      const roles: AccessControl.IRole[] = Array.from({ length: size }, (_, i) => {
        const inherits = [...(i + 1 < size ? [`n${i + 1}`] : []), ...(rng() < 0.05 ? [`n${any()}`] : [])]
        return { id: `n${i}`, inherits: rng() < 0.5 ? inherits : inherits.reverse(), name: `n${i}`, permissions: [] }
      })
      const assigned = Array.from({ length: 1 + Math.floor(rng() * 2) }, () => `n${any()}`)

      const levels = new Map(assigned.map((id) => [id, 0]))
      for (const [id, level] of levels) {
        for (const parent of roles[Number(id.slice(1))]?.inherits ?? []) {
          if (!levels.has(parent)) levels.set(parent, level + 1)
        }
      }

      const context = `seed ${seed}, assigned ${assigned.join(' and ')}`
      if (Math.max(...levels.values()) <= MAX_INHERITANCE_DEPTH) {
        seen.complete++
        expect(resolveEffectiveRoles(assigned, roles).sort(), context).toEqual([...levels.keys()].sort())
      } else {
        seen.refused++
        let error: unknown
        try {
          resolveEffectiveRoles(assigned, roles)
        } catch (err) {
          error = err
        }
        expect(hasIamErrorCode(error, 'IAM_INHERITANCE_TOO_DEEP'), context).toBe(true)
      }
    }
    expect(seen.complete).toBeGreaterThan(50)
    expect(seen.refused).toBeGreaterThan(50)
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
