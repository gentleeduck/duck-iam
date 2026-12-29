import { describe, expect, it } from 'vitest'
import type { MAX_INHERITANCE_DEPTH } from '../..'
import { defineRole } from '../../builder/role'
import type { AccessControl } from '../../types'
import { parseRoleRow, validatePolicy, validateRole, validateRoles } from '../validate'
import { detectCatastrophicRegex } from '../validate.libs'

describe('validateRoles()', () => {
  it('valid roles return valid=true', () => {
    const roles: AccessControl.IRole[] = [
      { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
      { id: 'editor', name: 'Editor', inherits: ['viewer'], permissions: [{ action: 'write', resource: 'post' }] },
    ]
    const result = validateRoles(roles)
    expect(result.valid).toBe(true)
    expect(result.issues.filter((i) => i.type === 'error')).toHaveLength(0)
  })

  it('detects duplicate role IDs', () => {
    const roles: AccessControl.IRole[] = [
      { id: 'viewer', name: 'Viewer', permissions: [] },
      { id: 'viewer', name: 'Viewer 2', permissions: [] },
    ]
    const result = validateRoles(roles)
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'DUPLICATE_ROLE_ID')).toBe(true)
  })

  it('detects dangling inherits references', () => {
    const roles: AccessControl.IRole[] = [{ id: 'editor', name: 'Editor', inherits: ['nonexistent'], permissions: [] }]
    const result = validateRoles(roles)
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'DANGLING_INHERIT')).toBe(true)
  })

  it('detects circular inheritance (warning)', () => {
    const roles: AccessControl.IRole[] = [
      { id: 'a', name: 'A', inherits: ['b'], permissions: [{ action: 'read', resource: 'post' }] },
      { id: 'b', name: 'B', inherits: ['a'], permissions: [{ action: 'write', resource: 'post' }] },
    ]
    const result = validateRoles(roles)
    expect(result.valid).toBe(true) // warnings don't make it invalid
    expect(result.issues.some((i) => i.code === 'CIRCULAR_INHERIT')).toBe(true)
  })

  it('does not warn about diamond inheritance (shared grandparent, not a cycle)', () => {
    const roles: AccessControl.IRole[] = [
      { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
      { id: 'editor', name: 'Editor', inherits: ['viewer'], permissions: [{ action: 'write', resource: 'post' }] },
      {
        id: 'moderator',
        name: 'Moderator',
        inherits: ['viewer'],
        permissions: [{ action: 'delete', resource: 'post' }],
      },
      { id: 'admin', name: 'Admin', inherits: ['editor', 'moderator'], permissions: [] },
    ]
    const result = validateRoles(roles)
    expect(result.issues.some((i) => i.code === 'CIRCULAR_INHERIT')).toBe(false)
  })

  it('warns about empty roles (no permissions, no inheritance)', () => {
    const roles: AccessControl.IRole[] = [{ id: 'empty', name: 'Empty', permissions: [] }]
    const result = validateRoles(roles)
    expect(result.issues.some((i) => i.code === 'EMPTY_ROLE')).toBe(true)
  })

  it('does not warn about roles with inheritance but no permissions', () => {
    const roles: AccessControl.IRole[] = [
      { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
      { id: 'inheritor', name: 'Inheritor', inherits: ['viewer'], permissions: [] },
    ]
    const result = validateRoles(roles)
    expect(result.issues.some((i) => i.code === 'EMPTY_ROLE')).toBe(false)
  })
})

describe('validatePolicy()', () => {
  const validPolicy = {
    id: 'p1',
    name: 'Test AccessControl.IPolicy',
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

  it('validates a correct policy', () => {
    const result = validatePolicy(validPolicy)
    expect(result.valid).toBe(true)
    expect(result.issues.filter((i) => i.type === 'error')).toHaveLength(0)
  })

  // SECURITY: the interpreter knows the policy it builds from the roles by this id. One saved under it was read as that
  // policy by `explain()` and `first-applicable`, which went past its deny, and as an ordinary one by the table.
  it('refuses the id the engine keeps for the policy it builds from the roles', () => {
    const result = validatePolicy({ ...validPolicy, id: '__rbac__' })
    expect(result.valid).toBe(false)
    expect(result.issues).toContainEqual({
      code: 'RESERVED_ID',
      message: 'The id "__rbac__" is kept for the policy the engine builds from the roles',
      path: 'id',
      type: 'error',
    })
    // An id or a name that only looks like it is fine.
    expect(validatePolicy({ ...validPolicy, id: '__rbac__2' }).valid).toBe(true)
    expect(validatePolicy({ ...validPolicy, id: '__RBAC__' }).valid).toBe(true)
    expect(validatePolicy({ ...validPolicy, name: '__rbac__' }).valid).toBe(true)
  })

  it('rejects non-object input', () => {
    expect(validatePolicy(null).valid).toBe(false)
    expect(validatePolicy('string').valid).toBe(false)
    expect(validatePolicy([]).valid).toBe(false)
    expect(validatePolicy(42).valid).toBe(false)
  })

  it('rejects missing id', () => {
    const result = validatePolicy({ ...validPolicy, id: '' })
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'MISSING_FIELD' && i.path === 'id')).toBe(true)
  })

  it('rejects missing name', () => {
    const result = validatePolicy({ ...validPolicy, name: '' })
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'MISSING_FIELD' && i.path === 'name')).toBe(true)
  })

  it('rejects invalid algorithm', () => {
    const result = validatePolicy({ ...validPolicy, algorithm: 'invalid' })
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INVALID_ALGORITHM')).toBe(true)
  })

  it('accepts all valid algorithms', () => {
    for (const algo of ['deny-overrides', 'allow-overrides', 'first-match', 'highest-priority']) {
      const result = validatePolicy({ ...validPolicy, algorithm: algo })
      expect(result.valid).toBe(true)
    }
  })

  it('rejects missing rules', () => {
    const { rules, ...noRules } = validPolicy
    const result = validatePolicy(noRules)
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'MISSING_FIELD' && i.path === 'rules')).toBe(true)
  })

  it('rejects invalid rule effect', () => {
    const result = validatePolicy({
      ...validPolicy,
      rules: [{ ...validPolicy.rules[0], effect: 'maybe' }],
    })
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INVALID_EFFECT')).toBe(true)
  })

  it('rejects invalid rule priority type', () => {
    const result = validatePolicy({
      ...validPolicy,
      rules: [{ ...validPolicy.rules[0], priority: 'high' }],
    })
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INVALID_TYPE' && i.path?.includes('priority'))).toBe(true)
  })

  it('rejects empty actions array', () => {
    const result = validatePolicy({
      ...validPolicy,
      rules: [{ ...validPolicy.rules[0], actions: [] }],
    })
    expect(result.valid).toBe(false)
  })

  it('rejects non-string actions', () => {
    const result = validatePolicy({
      ...validPolicy,
      rules: [{ ...validPolicy.rules[0], actions: [123] }],
    })
    expect(result.valid).toBe(false)
  })

  it('rejects empty resources array', () => {
    const result = validatePolicy({
      ...validPolicy,
      rules: [{ ...validPolicy.rules[0], resources: [] }],
    })
    expect(result.valid).toBe(false)
  })

  it('validates condition operators', () => {
    const result = validatePolicy({
      ...validPolicy,
      rules: [
        {
          ...validPolicy.rules[0],
          conditions: { all: [{ field: 'action', operator: 'invalid_op', value: 'x' }] },
        },
      ],
    })
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INVALID_OPERATOR')).toBe(true)
  })

  it('validates condition group structure', () => {
    const result = validatePolicy({
      ...validPolicy,
      rules: [
        {
          ...validPolicy.rules[0],
          conditions: { invalid: [] },
        },
      ],
    })
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INVALID_CONDITION')).toBe(true)
  })

  it('warns about duplicate rule IDs', () => {
    const result = validatePolicy({
      ...validPolicy,
      rules: [validPolicy.rules[0], validPolicy.rules[0]],
    })
    expect(result.issues.some((i) => i.code === 'DUPLICATE_RULE_ID')).toBe(true)
  })

  it('validates targets if provided', () => {
    const result = validatePolicy({
      ...validPolicy,
      targets: 'invalid',
    })
    expect(result.valid).toBe(false)
  })

  it('validates targets.actions must be array', () => {
    const result = validatePolicy({
      ...validPolicy,
      targets: { actions: 'not-an-array' },
    })
    expect(result.valid).toBe(false)
  })

  it('rejects invalid version type', () => {
    const result = validatePolicy({ ...validPolicy, version: 'one' })
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INVALID_TYPE' && i.path === 'version')).toBe(true)
  })

  it('accepts numeric version', () => {
    const result = validatePolicy({ ...validPolicy, version: 2 })
    expect(result.valid).toBe(true)
  })

  it('warns on unresolvable condition field (silent-null at runtime)', () => {
    // A field outside subject/resource/environment (or the action/scope shorthands) resolves to null at runtime, so
    // the rule never matches; warn at validate time.
    const policy = {
      ...validPolicy,
      rules: [
        {
          id: 'r1',
          effect: 'allow',
          priority: 10,
          actions: ['read'],
          resources: ['post'],
          conditions: { all: [{ field: 'user.attributes.role', operator: 'eq', value: 'admin' }] },
        },
      ],
    }
    const result = validatePolicy(policy)
    expect(result.issues.some((i) => i.code === 'UNRESOLVABLE_FIELD')).toBe(true)
  })

  it('warns on unresolvable $-prefixed condition value', () => {
    const policy = {
      ...validPolicy,
      rules: [
        {
          id: 'r1',
          effect: 'allow',
          priority: 10,
          actions: ['read'],
          resources: ['post'],
          conditions: { all: [{ field: 'subject.id', operator: 'eq', value: '$user.id' }] },
        },
      ],
    }
    const result = validatePolicy(policy)
    expect(result.issues.some((i) => i.code === 'UNRESOLVABLE_VALUE')).toBe(true)
  })

  it('accepts resolvable shorthand condition fields (action, scope)', () => {
    const policy = {
      ...validPolicy,
      rules: [
        {
          id: 'r1',
          effect: 'allow',
          priority: 10,
          actions: ['read'],
          resources: ['post'],
          conditions: { all: [{ field: 'action', operator: 'eq', value: 'read' }] },
        },
      ],
    }
    const result = validatePolicy(policy)
    expect(result.issues.some((i) => i.code === 'UNRESOLVABLE_FIELD')).toBe(false)
  })

  it('rejects rule with too many actions (DoS bound)', () => {
    const policy = {
      ...validPolicy,
      rules: [
        {
          id: 'r1',
          effect: 'allow',
          priority: 10,
          actions: Array.from({ length: 101 }, (_, i) => `a${i}`),
          resources: ['post'],
          conditions: { all: [] },
        },
      ],
    }
    const result = validatePolicy(policy)
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'LIMIT_EXCEEDED' && i.path?.endsWith('actions'))).toBe(true)
  })

  it('rejects rule with too many resources (DoS bound)', () => {
    const policy = {
      ...validPolicy,
      rules: [
        {
          id: 'r1',
          effect: 'allow',
          priority: 10,
          actions: ['read'],
          resources: Array.from({ length: 101 }, (_, i) => `r${i}`),
          conditions: { all: [] },
        },
      ],
    }
    const result = validatePolicy(policy)
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'LIMIT_EXCEEDED' && i.path?.endsWith('resources'))).toBe(true)
  })

  it('rejects rule with too-large actionxresource cartesian', () => {
    // 50 x 50 = 2500 > 1000 cartesian cap.
    const policy = {
      ...validPolicy,
      rules: [
        {
          id: 'r1',
          effect: 'allow',
          priority: 10,
          actions: Array.from({ length: 50 }, (_, i) => `a${i}`),
          resources: Array.from({ length: 50 }, (_, i) => `r${i}`),
          conditions: { all: [] },
        },
      ],
    }
    const result = validatePolicy(policy)
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'LIMIT_EXCEEDED' && i.message.includes('cartesian'))).toBe(true)
  })

  it('rejects policy with too many rules', () => {
    const policy = {
      ...validPolicy,
      rules: Array.from({ length: 1001 }, (_, i) => ({
        id: `r${i}`,
        effect: 'allow',
        priority: 10,
        actions: ['read'],
        resources: ['post'],
        conditions: { all: [] },
      })),
    }
    const result = validatePolicy(policy)
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'LIMIT_EXCEEDED' && i.path === 'rules')).toBe(true)
  })

  it('warns on overly broad allow (*/*/no conditions)', () => {
    const policy = {
      ...validPolicy,
      rules: [
        {
          id: 'r-broad',
          effect: 'allow',
          priority: 10,
          actions: ['*'],
          resources: ['*'],
          conditions: { all: [] },
        },
      ],
    }
    const result = validatePolicy(policy)
    expect(result.issues.some((i) => i.code === 'BROAD_ALLOW')).toBe(true)
    // Warning, not error - broad-allow may be intentional (super-admin).
    expect(result.valid).toBe(true)
  })

  it('does not warn on broad allow when conditions narrow it', () => {
    const policy = {
      ...validPolicy,
      rules: [
        {
          id: 'r-conditional-broad',
          effect: 'allow',
          priority: 10,
          actions: ['*'],
          resources: ['*'],
          conditions: { all: [{ field: 'subject.attributes.admin', operator: 'eq', value: true }] },
        },
      ],
    }
    const result = validatePolicy(policy)
    expect(result.issues.some((i) => i.code === 'BROAD_ALLOW')).toBe(false)
  })
})

describe('validateRoles() - inheritance depth', () => {
  it('errors when inheritance chain exceeds MAX_INHERITANCE_DEPTH', async () => {
    const { MAX_INHERITANCE_DEPTH } = await import('../../rbac')
    const { validateRoles } = await import('../validate')
    const roles: AccessControl.IRole[] = []
    for (let i = 0; i <= MAX_INHERITANCE_DEPTH + 1; i++) {
      roles.push({
        id: `r${i}`,
        name: `R${i}`,
        permissions: [],
        ...(i > 0 ? { inherits: [`r${i - 1}`] } : {}),
      })
    }
    const result = validateRoles(roles)
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'INHERITANCE_TOO_DEEP')).toBe(true)
  })

  it('stops at the cap on a chain of thousands instead of following it to the end', async () => {
    const { MAX_INHERITANCE_DEPTH } = await import('../../rbac')
    const { validateRoles } = await import('../validate')
    const count = 20_000
    const roles: AccessControl.IRole[] = Array.from({ length: count }, (_, i) => ({
      id: `r${i}`,
      inherits: i > 0 ? [`r${i - 1}`] : [],
      name: `R${i}`,
      permissions: [],
    }))
    const errors = validateRoles(roles).issues.filter((i) => i.type === 'error')
    expect(errors.map(({ code, message }) => `${code} ${message.split(' from ')[0]}`)).toEqual(
      roles.slice(MAX_INHERITANCE_DEPTH + 1).map((_, i) => `INHERITANCE_TOO_DEEP Role "r${i + 33}" inherits "r${i}"`),
    )
  })

  it('accepts inheritance chain at exactly MAX_INHERITANCE_DEPTH', async () => {
    const { MAX_INHERITANCE_DEPTH } = await import('../../rbac')
    const { validateRoles } = await import('../validate')
    const roles: AccessControl.IRole[] = []
    for (let i = 0; i <= MAX_INHERITANCE_DEPTH; i++) {
      roles.push({
        id: `r${i}`,
        name: `R${i}`,
        permissions: [],
        ...(i > 0 ? { inherits: [`r${i - 1}`] } : {}),
      })
    }
    const result = validateRoles(roles)
    expect(result.issues.some((i) => i.code === 'INHERITANCE_TOO_DEEP')).toBe(false)
  })
})

describe('validateRoles() and the engine agree on which chain is too long', () => {
  const chain = (levels: number, shortcut: string[] = []): AccessControl.IRole[] =>
    Array.from({ length: levels + 1 }, (_, i) => ({
      id: `r${i}`,
      name: `R${i}`,
      permissions: [{ action: 'read', resource: 'post' }],
      ...(i < levels && { inherits: i === 0 ? [`r1`, ...shortcut] : [`r${i + 1}`] }),
    }))

  it.each([
    ['as long as allowed', chain(32), []],
    ['one level longer', chain(33), ['r0']],
    ['two levels longer', chain(34), ['r0', 'r1']],
    // Every role is within 32 levels of `r0` through the shortcut, so nothing is out of reach.
    ['long, with a shorter way in', chain(40, ['r20']), ['r1', 'r2', 'r3', 'r4', 'r5', 'r6', 'r7']],
  ])('%s', async (_name, roles, tooDeep) => {
    const { resolveEffectiveRoles } = await import('../../rbac')
    const { validateRoles } = await import('../validate')
    const refused = roles.filter((role) => {
      try {
        resolveEffectiveRoles([role.id], roles)
        return false
      } catch {
        return true
      }
    })
    expect(refused.map((role) => role.id)).toEqual(tooDeep)
    expect(validateRoles(roles).issues.map((issue) => `${issue.code} ${issue.roleId}`)).toEqual(
      tooDeep.map((id) => `INHERITANCE_TOO_DEEP ${id}`),
    )
  })

  it('agrees with the engine on every role of a random catalog, and names one that is too far up', async () => {
    const { resolveEffectiveRoles } = await import('../../rbac')
    const { validateRoles } = await import('../validate')
    const levelsUp = (from: string, to: string, roles: readonly AccessControl.IRole[]): number => {
      const met = new Map([[from, 0]])
      for (const [id, depth] of met) {
        for (const parent of roles.find((role) => role.id === id)?.inherits ?? []) {
          if (!met.has(parent)) met.set(parent, depth + 1)
        }
      }
      return met.get(to) ?? Number.NaN
    }
    let seed = 11
    const random = (below: number) => {
      seed = (seed * 48_271) % 2_147_483_647
      return seed % below
    }
    let refused = 0
    let accepted = 0
    for (let run = 0; run < 300; run++) {
      const size = 34 + random(40)
      // A long chain with a few ways across it, in both directions, and now and then an id that nothing defines.
      const roles = Array.from(
        { length: size },
        (_, i): AccessControl.IRole => ({
          id: `r${i}`,
          inherits: [
            ...(random(8) === 0 ? [`r${random(size + 2)}`] : []),
            ...(i + 1 < size ? [`r${i + 1}`] : []),
            ...(random(8) === 0 ? [`r${random(size)}`] : []),
          ],
          name: `R${i}`,
          permissions: [],
        }),
      )
      const byEngine = roles.flatMap(({ id }) => {
        try {
          resolveEffectiveRoles([id], roles)
          accepted++
          return []
        } catch {
          refused++
          return [id]
        }
      })
      const tooDeep = validateRoles(roles).issues.filter((issue) => issue.code === 'INHERITANCE_TOO_DEEP')
      expect(tooDeep.map((issue) => issue.roleId)).toEqual(byEngine)
      for (const { message, roleId = '' } of tooDeep) {
        expect(levelsUp(roleId, /inherits "(.*)" from/.exec(message)?.[1] ?? '', roles)).toBe(33)
      }
    }
    expect(Math.min(accepted, refused)).toBeGreaterThan(1_000)
  })

  it('reads each role at most once a level, however many roles lead to it', async () => {
    const { validateRoles } = await import('../validate')
    let reads = 0
    const size = 300
    const roles = Array.from({ length: size }, (_, i): AccessControl.IRole => {
      const inherits = [`r${(i * 7 + 1) % size}`, `r${(i * 11 + 5) % size}`]
      const rest: AccessControl.IRole = { id: `r${i}`, name: `R${i}`, permissions: [] }
      return Object.defineProperty(rest, 'inherits', {
        enumerable: true,
        get: () => {
          reads++
          return inherits
        },
      })
    })
    expect(validateRoles(roles).issues.some((issue) => issue.type === 'error')).toBe(false)
    expect(reads).toBeLessThan(size * 40)
  })

  it('names a role once when two rows have its id', async () => {
    const { validateRoles } = await import('../validate')
    const [first, ...others] = chain(33)
    if (first === undefined) throw new Error('an empty chain')
    const { issues } = validateRoles([first, ...others, first])
    expect(issues.map(({ code, roleId }) => `${code} ${roleId}`)).toEqual([
      'DUPLICATE_ROLE_ID r0',
      'INHERITANCE_TOO_DEEP r0',
    ])
  })

  it('names both ends of the chain', async () => {
    const { validateRoles } = await import('../validate')
    expect(validateRoles(chain(33)).issues.map((issue) => issue.message)).toEqual([
      'Role "r0" inherits "r33" from more than 32 levels up, so every check is denied for whoever holds it',
    ])
  })
})

describe('validateRoles() - circles', () => {
  const role = (id: string, inherits: string[]): AccessControl.IRole => ({
    id,
    inherits,
    name: id,
    permissions: [{ action: 'read', resource: 'post' }],
  })
  /** Each role that leads into a circle, with the role its warning names. */
  const circles = (roles: AccessControl.IRole[]): string[] =>
    validateRoles(roles)
      .issues.filter((issue) => issue.code === 'CIRCULAR_INHERIT')
      .map(({ message, roleId }) => `${roleId} > ${/cycle includes "(.*)"/.exec(message)?.[1]}`)

  it.each<[string, Record<string, string[]>, string[]]>([
    ['a role that inherits itself', { a: ['a'] }, ['a > a']],
    ['two that inherit each other', { a: ['b'], b: ['a'] }, ['a > a', 'b > b']],
    ['roles below a circle', { c: ['d'], d: ['a'], a: ['b'], b: ['a'] }, ['c > a', 'd > a', 'a > a', 'b > b']],
    ['a circle behind the second parent', { a: ['plain', 'b'], b: ['a'], plain: [] }, ['a > a', 'b > b']],
    ['two circles, the first parent first', { c: ['b', 'a'], a: ['a'], b: ['b'] }, ['c > b', 'a > a', 'b > b']],
    ['an id that nothing defines', { a: ['gone', 'b'], b: [] }, []],
  ])('names the role the walk up comes back to: %s', (_name, graph, named) => {
    expect(circles(Object.entries(graph).map(([id, inherits]) => role(id, inherits)))).toEqual(named)
  })

  it('names a role once when two rows have its id', () => {
    expect(circles([role('a', []), role('b', ['a']), role('a', ['b'])])).toEqual(['a > a', 'b > b'])
  })

  it('finds a circle of more roles than the engine follows', () => {
    const ring = Array.from({ length: 40 }, (_, i) => role(`r${i}`, [`r${(i + 1) % 40}`]))
    expect(circles(ring)).toEqual(ring.map(({ id }) => `${id} > ${id}`))
  })

  it('agrees with following every way up, on random graphs', () => {
    let seed = 7
    const random = (below: number) => {
      seed = (seed * 48_271) % 2_147_483_647
      return seed % below
    }
    /** The first role met twice on one way up, trying the parents in order. */
    const comesBackTo = (id: string, graph: Map<string, string[]>, way: string[] = []): string | undefined => {
      if (way.includes(id)) return id
      for (const parent of graph.get(id) ?? []) {
        const back = comesBackTo(parent, graph, [...way, id])
        if (back !== undefined) return back
      }
      return undefined
    }
    let found = 0
    for (let run = 0; run < 3_000; run++) {
      const size = 1 + random(7)
      const graph = new Map(
        Array.from({ length: size }, (_, i) => [
          `r${i}`,
          Array.from({ length: random(3) }, () => `r${random(size + 1)}`),
        ]),
      )
      const expected = [...graph.keys()].flatMap((id) => {
        const back = comesBackTo(id, graph)
        return back === undefined ? [] : [`${id} > ${back}`]
      })
      found += expected.length
      expect(circles([...graph].map(([id, inherits]) => role(id, inherits)))).toEqual(expected)
    }
    expect(found).toBeGreaterThan(1_000)
  })

  it('does not try every way up when roles share their parents', () => {
    const levels = 16
    let reads = 0
    // Two roles a level, and each inherits both of the next, so the ways up double with every level.
    const roles = Array.from({ length: levels * 2 }, (_, i): AccessControl.IRole => {
      const next = 2 * (Math.floor(i / 2) + 1)
      const { inherits, ...rest } = role(`r${i}`, next < levels * 2 ? [`r${next}`, `r${next + 1}`] : [])
      return Object.defineProperty(rest, 'inherits', {
        enumerable: true,
        get: () => {
          reads++
          return inherits
        },
      })
    })
    expect(validateRoles(roles).issues).toEqual([])
    expect(reads).toBeLessThan(2_000)
  })
})

describe('condition validator bounds (H1, H2)', () => {
  it('refuses condition fields longer than MAX_FIELD_LENGTH', () => {
    const longField = `subject.${'a'.repeat(300)}`
    const policy: AccessControl.IPolicy = {
      id: 'p',
      name: 'P',
      algorithm: 'deny-overrides',
      rules: [
        {
          id: 'r',
          effect: 'allow',
          priority: 0,
          actions: ['read'],
          resources: ['post'],
          conditions: { all: [{ field: longField, operator: 'eq', value: 'x' }] },
        },
      ],
    }
    const result = validatePolicy(policy)
    expect(result.issues.some((i) => i.code === 'LIMIT_EXCEEDED' && (i.path ?? '').endsWith('.field'))).toBe(true)
  })

  it('refuses condition trees nested beyond MAX_CONDITION_DEPTH', () => {
    let group: AccessControl.IConditionGroup = {
      all: [{ field: 'subject.id', operator: 'eq', value: 'u' }],
    }
    for (let i = 0; i < 15; i++) group = { all: [group] }
    const policy: AccessControl.IPolicy = {
      id: 'p',
      name: 'P',
      algorithm: 'deny-overrides',
      rules: [{ id: 'r', effect: 'allow', priority: 0, actions: ['read'], resources: ['post'], conditions: group }],
    }
    const result = validatePolicy(policy)
    expect(result.issues.some((i) => i.code === 'LIMIT_EXCEEDED' && i.message.includes('nesting'))).toBe(true)
  })

  it('accepts trees at MAX_CONDITION_DEPTH', () => {
    let group: AccessControl.IConditionGroup = {
      all: [{ field: 'subject.id', operator: 'eq', value: 'u' }],
    }
    for (let i = 0; i < 5; i++) group = { all: [group] }
    const policy: AccessControl.IPolicy = {
      id: 'p',
      name: 'P',
      algorithm: 'deny-overrides',
      rules: [{ id: 'r', effect: 'allow', priority: 0, actions: ['read'], resources: ['post'], conditions: group }],
    }
    const result = validatePolicy(policy)
    expect(result.issues.some((i) => i.code === 'LIMIT_EXCEEDED' && i.message.includes('nesting'))).toBe(false)
  })
})

describe('validateRole() - single-row guard (P0)', () => {
  it('accepts a minimal valid role', () => {
    const result = validateRole({ id: 'viewer', name: 'Viewer', permissions: [] })
    expect(result.valid).toBe(true)
    expect(result.issues).toHaveLength(0)
  })

  it('accepts a role with inherits as an array of strings', () => {
    const result = validateRole({ id: 'editor', name: 'E', permissions: [], inherits: ['viewer'] })
    expect(result.valid).toBe(true)
  })

  it('rejects non-object input', () => {
    expect(validateRole(null).valid).toBe(false)
    expect(validateRole(42).valid).toBe(false)
    expect(validateRole([]).valid).toBe(false)
    expect(validateRole('string').valid).toBe(false)
  })

  it('rejects missing or empty id', () => {
    expect(validateRole({ permissions: [] }).valid).toBe(false)
    expect(validateRole({ id: '', permissions: [] }).valid).toBe(false)
    expect(validateRole({ id: 7, permissions: [] }).valid).toBe(false)
  })

  it('rejects missing permissions array', () => {
    const r = validateRole({ id: 'r' })
    expect(r.valid).toBe(false)
    expect(r.issues.some((i) => i.path === 'permissions')).toBe(true)
  })

  it('rejects non-string entries in inherits', () => {
    const r = validateRole({ id: 'r', permissions: [], inherits: ['ok', 5] })
    expect(r.valid).toBe(false)
    expect(r.issues.some((i) => i.path === 'inherits[1]')).toBe(true)
  })

  it('rejects non-array inherits', () => {
    const r = validateRole({ id: 'r', permissions: [], inherits: 'viewer' })
    expect(r.valid).toBe(false)
  })
})

describe('detectCatastrophicRegex() (P1)', () => {
  it('flags nested quantifier `(a+)+$`', () => {
    const r = detectCatastrophicRegex('(a+)+$')
    expect(r.safe).toBe(false)
    expect(r.reason).toMatch(/nested quantifier/i)
  })

  it('flags nested quantifier variants `(a*)*`, `(a+)*`, `(a*)+`', () => {
    for (const pat of ['(a*)*', '(a+)*', '(a*)+']) {
      expect(detectCatastrophicRegex(pat).safe).toBe(false)
    }
  })

  it('flags alternation inside a quantified group', () => {
    const r = detectCatastrophicRegex('(foo|bar)+')
    expect(r.safe).toBe(false)
    expect(r.reason).toMatch(/alternation/i)
  })

  it('flags patterns with more than 4 unbounded quantifiers', () => {
    const r = detectCatastrophicRegex('a+b+c+d+e+f+')
    expect(r.safe).toBe(false)
    expect(r.reason).toMatch(/unbounded quantifiers/i)
  })

  it('accepts safe anchored literals', () => {
    expect(detectCatastrophicRegex('^hello$').safe).toBe(true)
    expect(detectCatastrophicRegex('^[a-z0-9_-]+$').safe).toBe(true)
    expect(detectCatastrophicRegex('^user-\\d{1,8}$').safe).toBe(true)
  })

  it('accepts simple character-class patterns under quantifier limit', () => {
    // 3 unbounded quantifiers - under the limit of 4.
    expect(detectCatastrophicRegex('[a-z]+@[a-z]+\\.[a-z]+').safe).toBe(true)
  })

  it('rejects patterns exceeding MAX_REGEX_LENGTH', () => {
    const r = detectCatastrophicRegex('a'.repeat(200))
    expect(r.safe).toBe(false)
    expect(r.reason).toMatch(/MAX_REGEX_LENGTH/)
  })

  it('does not mistake escaped quantifiers in a group body for nested quantifiers', () => {
    // The body `\+` is a literal plus, so the outer `+` is not a nested quantifier.
    expect(detectCatastrophicRegex('(\\+)+').safe).toBe(true)
  })

  it('flags backreference followed by `+` quantifier', () => {
    const r = detectCatastrophicRegex('(\\w+)\\1+')
    expect(r.safe).toBe(false)
    expect(r.reason).toBe('backref-quantifier')
  })

  it('flags `(.*)\\1+` backreference + quantifier', () => {
    const r = detectCatastrophicRegex('(.*)\\1+')
    expect(r.safe).toBe(false)
    expect(r.reason).toBe('backref-quantifier')
  })

  it('flags named backreference `(?<name>\\w+)\\k<name>+`', () => {
    const r = detectCatastrophicRegex('(?<name>\\w+)\\k<name>+')
    expect(r.safe).toBe(false)
    expect(r.reason).toBe('backref-quantifier')
  })

  it('flags `a{1,1000000}` bounded-large quantifier', () => {
    const r = detectCatastrophicRegex('a{1,1000000}')
    expect(r.safe).toBe(false)
    expect(r.reason).toBe('bounded-large-quantifier')
  })

  it('accepts `a{1,1000}` (at the threshold)', () => {
    expect(detectCatastrophicRegex('a{1,1000}').safe).toBe(true)
  })

  it('flags `(?=(a+)+)` lookaround containing a quantified group', () => {
    const r = detectCatastrophicRegex('(?=(a+)+)')
    expect(r.safe).toBe(false)
    expect(r.reason).toBe('lookaround-with-quantified-group')
  })

  it('flags `(?<=(a*)*)` lookbehind containing a quantified group', () => {
    const r = detectCatastrophicRegex('(?<=(a*)*)')
    expect(r.safe).toBe(false)
    expect(r.reason).toBe('lookaround-with-quantified-group')
  })

  it('accepts `(?<=foo)` lookbehind without inner quantifier', () => {
    expect(detectCatastrophicRegex('(?<=foo)').safe).toBe(true)
  })
})

describe('validatePolicy() rejects catastrophic matches patterns (P1)', () => {
  it('flags a rule whose `matches` condition is catastrophic', () => {
    const policy = {
      id: 'p-redos',
      name: 'ReDoS',
      algorithm: 'deny-overrides',
      rules: [
        {
          id: 'r1',
          effect: 'allow',
          priority: 10,
          actions: ['read'],
          resources: ['post'],
          conditions: {
            all: [{ field: 'subject.id', operator: 'matches', value: '(a+)+$' }],
          },
        },
      ],
    }
    const result = validatePolicy(policy)
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'ERR_REGEX_CATASTROPHIC')).toBe(true)
  })

  it('accepts a rule whose `matches` condition is a safe anchored literal', () => {
    const policy = {
      id: 'p-safe',
      name: 'Safe',
      algorithm: 'deny-overrides',
      rules: [
        {
          id: 'r1',
          effect: 'allow',
          priority: 10,
          actions: ['read'],
          resources: ['post'],
          conditions: {
            all: [{ field: 'subject.id', operator: 'matches', value: '^user-[a-z0-9]+$' }],
          },
        },
      ],
    }
    const result = validatePolicy(policy)
    expect(result.issues.filter((i) => i.code === 'ERR_REGEX_CATASTROPHIC')).toHaveLength(0)
  })
})

// Every save refuses a role with a blank name, while build() and validateRole took one.
describe('validateRole() and a role with no name', () => {
  it.each([
    ['missing', undefined],
    ['empty', ''],
    ['white space', ' \t'],
    ['no text', 5],
  ])('%s', (_, name) => {
    const role = { id: 'editor', name, permissions: [{ action: 'read', resource: 'post' }] }
    const result = validateRole(role)
    expect(result.valid).toBe(false)
    expect(result.issues).toContainEqual(
      expect.objectContaining({ code: 'MISSING_FIELD', path: 'name', type: 'error' }),
    )
  })

  it('still reads a stored row without one, since the evaluator never reads the name', () => {
    const row = { id: 'editor', name: '', permissions: [{ action: 'read', resource: 'post' }] }
    expect(parseRoleRow(row)).toBe(row)
  })

  it('refuses one in build()', () => {
    expect(() => defineRole('editor').name(' ').grant('read', 'post').build()).toThrow(/IAM_VALIDATION_FAILED/)
    expect(defineRole('editor').grant('read', 'post').build().name).toBe('editor')
  })
})
