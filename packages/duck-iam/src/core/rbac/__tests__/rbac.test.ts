import { describe, expect, it, vi } from 'vitest'
import { type IamError, metaOf } from '../../errors'
import { evaluate } from '../../evaluate/evaluate'
import type { AccessControl } from '../../types'
import { MAX_INHERITANCE_DEPTH, resolveEffectiveRoles, rolesToPolicy } from '../rbac'
import { grantOriginOf } from '../rbac.libs'

const viewer: AccessControl.IRole = {
  id: 'viewer',
  name: 'Viewer',
  permissions: [
    { action: 'read', resource: 'post' },
    { action: 'read', resource: 'comment' },
  ],
}

const editor: AccessControl.IRole = {
  id: 'editor',
  name: 'Editor',
  inherits: ['viewer'],
  permissions: [
    { action: 'create', resource: 'post' },
    { action: 'update', resource: 'post' },
  ],
}

const admin: AccessControl.IRole = {
  id: 'admin',
  name: 'Admin',
  inherits: ['editor'],
  permissions: [{ action: 'manage', resource: '*' }],
}

const scopedEditor: AccessControl.IRole = {
  id: 'org-editor',
  name: 'Org Editor',
  scope: 'org-1',
  permissions: [{ action: 'update', resource: 'post' }],
}

describe('resolveEffectiveRoles()', () => {
  const allRoles = [viewer, editor, admin]

  it('returns the assigned role itself', () => {
    expect(resolveEffectiveRoles(['viewer'], allRoles)).toContain('viewer')
  })

  it('includes inherited roles', () => {
    const effective = resolveEffectiveRoles(['editor'], allRoles)
    expect(effective).toContain('editor')
    expect(effective).toContain('viewer')
  })

  it('resolves deeply nested inheritance', () => {
    const effective = resolveEffectiveRoles(['admin'], allRoles)
    expect(effective).toContain('admin')
    expect(effective).toContain('editor')
    expect(effective).toContain('viewer')
  })

  it('handles unknown roles gracefully', () => {
    const effective = resolveEffectiveRoles(['nonexistent'], allRoles)
    expect(effective).toContain('nonexistent')
    expect(effective).toHaveLength(1)
  })

  it('handles circular inheritance', () => {
    const circA: AccessControl.IRole = { id: 'a', name: 'A', inherits: ['b'], permissions: [] }
    const circB: AccessControl.IRole = { id: 'b', name: 'B', inherits: ['a'], permissions: [] }
    const effective = resolveEffectiveRoles(['a'], [circA, circB])
    expect(effective).toContain('a')
    expect(effective).toContain('b')
    // should not hang or throw
  })

  it('deduplicates roles', () => {
    const effective = resolveEffectiveRoles(['admin', 'editor'], allRoles)
    const unique = [...new Set(effective)]
    expect(effective.length).toBe(unique.length)
  })

  it('lists a role, then what it inherits, in the order it names them', () => {
    const role = (id: string, inherits: string[] = []): AccessControl.IRole => ({
      id,
      inherits,
      name: id,
      permissions: [],
    })
    const roles = [
      role('a', ['c', 'b']),
      role('b', ['d']),
      role('c', ['e', 'd']),
      role('d'),
      role('e'),
      role('z', ['e']),
    ]
    expect(resolveEffectiveRoles(['z', 'a'], roles)).toEqual(['z', 'e', 'a', 'c', 'd', 'b'])
  })

  it('a role may inherit more roles than a call takes arguments', () => {
    const parents = Array.from(
      { length: 200_000 },
      (_, i): AccessControl.IRole => ({
        id: `p${i}`,
        name: 'P',
        permissions: [],
      }),
    )
    const all: AccessControl.IRole = { id: 'all', inherits: parents.map(({ id }) => id), name: 'All', permissions: [] }
    expect(resolveEffectiveRoles(['all'], [all, ...parents])).toHaveLength(200_001)
  })

  // SECURITY: passed over, a role that cannot be read would be missing from a deny that targets it.
  it.each([
    ['text', 'viewer', '`inherits` is not an array'],
    ['a number', 5, '`inherits` is not an array'],
    ['an object', { 0: 'viewer' }, '`inherits` is not an array'],
    ['a Set', new Set(['viewer']), '`inherits` is not an array'],
    ['a list in a list', [['viewer']], '`inherits[0]` is not a string'],
  ])('refuses, by name, a role on the way that inherits %s', (_what, inherits, problem) => {
    const broken = { id: 'broken', inherits, name: 'Broken', permissions: [] } as unknown as AccessControl.IRole
    const below: AccessControl.IRole = { id: 'below', inherits: ['broken'], name: 'Below', permissions: [] }
    const roles = [viewer, below, broken]
    for (const held of ['broken', 'below']) {
      let meta: unknown
      try {
        resolveEffectiveRoles([held], roles)
      } catch (err) {
        meta = metaOf(err as IamError<'IAM_POLICY_COMPILE_FAILED'>, 'IAM_POLICY_COMPILE_FAILED')
      }
      expect(meta).toEqual({ detail: `role "broken": ${problem}`, policyId: '__rbac__' })
    }
    expect(resolveEffectiveRoles(['viewer'], roles)).toEqual(['viewer'])
  })
})

// A phantom inherited id would match ABAC `subject.roles contains` rules. Directly assigned ids stay (pinned above).
describe('resolveEffectiveRoles() over a map of roles by id', () => {
  it('answers and reports exactly as it does over the list', () => {
    const list = [viewer, editor, admin]
    const byId = new Map(list.map((role) => [role.id, role]))
    for (const assigned of [['admin'], ['viewer', 'editor'], ['ghost', 'editor'], []]) {
      const reported: Record<'list' | 'map', string[]> = { list: [], map: [] }
      const fromList = resolveEffectiveRoles(assigned, list, (id) => reported.list.push(id))
      const fromMap = resolveEffectiveRoles(assigned, byId, (id) => reported.map.push(id))
      expect(fromMap).toEqual(fromList)
      expect(reported.map).toEqual(reported.list)
    }
  })
})

describe('resolveEffectiveRoles() drops inherited ids that no role defines', () => {
  const ghostParent: AccessControl.IRole = { id: 'r', inherits: ['ghost'], name: 'R', permissions: [] }

  it('an inherited id with no definition does not reach the effective set', () => {
    expect(resolveEffectiveRoles(['r'], [ghostParent])).toEqual(['r'])
  })

  it('the surviving roles are unaffected by the dangling sibling', () => {
    const withReal: AccessControl.IRole = { id: 'r2', inherits: ['ghost', 'viewer'], name: 'R2', permissions: [] }
    expect(resolveEffectiveRoles(['r2'], [withReal, viewer]).sort()).toEqual(['r2', 'viewer'])
  })

  it('deleting a role removes its id from the set of anyone inheriting it', () => {
    // Same assignment and `inherits`; only the definition goes away.
    const ghost: AccessControl.IRole = { id: 'ghost', name: 'Ghost', permissions: [] }
    expect(resolveEffectiveRoles(['r'], [ghostParent, ghost]).sort()).toEqual(['ghost', 'r'])
    expect(resolveEffectiveRoles(['r'], [ghostParent]).sort()).toEqual(['r'])
  })

  it('a dangling id deeper in the chain is dropped too', () => {
    const mid: AccessControl.IRole = { id: 'mid', inherits: ['ghost'], name: 'Mid', permissions: [] }
    const top: AccessControl.IRole = { id: 'top', inherits: ['mid'], name: 'Top', permissions: [] }
    expect(resolveEffectiveRoles(['top'], [top, mid]).sort()).toEqual(['mid', 'top'])
  })

  it('an id that is both dangling-inherited and directly assigned is kept', () => {
    // The assignment wins over the drop, whichever walk reaches the id first.
    expect(resolveEffectiveRoles(['r', 'ghost'], [ghostParent]).sort()).toEqual(['ghost', 'r'])
    expect(resolveEffectiveRoles(['ghost', 'r'], [ghostParent]).sort()).toEqual(['ghost', 'r'])
  })

  it('a chain that dangles at its root still yields the roles above it', () => {
    const a: AccessControl.IRole = { id: 'a', inherits: ['b'], name: 'A', permissions: [] }
    const b: AccessControl.IRole = { id: 'b', inherits: ['gone'], name: 'B', permissions: [] }
    expect(resolveEffectiveRoles(['a'], [a, b]).sort()).toEqual(['a', 'b'])
  })
})

describe('rolesToPolicy()', () => {
  it('converts roles into a policy with rules', () => {
    const policy = rolesToPolicy([viewer])
    expect(policy.id).toBe('__rbac__')
    expect(policy.algorithm).toBe('allow-overrides')
    expect(policy.rules).toHaveLength(2) // viewer has 2 permissions: read post, read comment
  })

  it('each permission becomes a rule with role membership condition', () => {
    const policy = rolesToPolicy([viewer])
    for (const rule of policy.rules) {
      expect(rule.effect).toBe('allow')
      // Each rule should require subject.roles contains the role id
      const conditions = rule.conditions.all ?? []
      const hasRoleCheck = conditions.some(
        (c) => 'field' in c && c.field === 'subject.roles' && c.operator === 'contains',
      )
      expect(hasRoleCheck).toBe(true)
    }
  })

  it('inherits parent permissions', () => {
    const policy = rolesToPolicy([viewer, editor])
    // Inherited viewer perms are emitted as separate rules under "Editor:", parent-first.
    const editorRules = policy.rules.filter((r) => r.description?.startsWith('Editor:'))
    // Editor should have: inherited viewer (read post, read comment) + own (create post, update post)
    expect(editorRules).toHaveLength(4)
    const editorActions = editorRules.map((r) => r.actions[0])
    expect(editorActions).toEqual(expect.arrayContaining(['read', 'read', 'create', 'update']))
  })

  it('adds scope condition for scoped roles', () => {
    const policy = rolesToPolicy([scopedEditor])
    const rules = policy.rules.filter((r) => r.description?.startsWith('Org Editor:'))
    expect(rules.length).toBe(1)

    const conditions = rules[0]!.conditions.all ?? []
    const hasScopeCheck = conditions.some(
      (c) => 'field' in c && c.field === 'scope' && c.operator === 'eq' && c.value === 'org-1',
    )
    expect(hasScopeCheck).toBe(true)
  })

  it('wildcard scope does not add scope condition', () => {
    const globalRole: AccessControl.IRole = {
      id: 'global',
      name: 'Global',
      scope: '*',
      permissions: [{ action: 'read', resource: 'post' }],
    }
    const policy = rolesToPolicy([globalRole])
    const conditions = policy.rules[0]!.conditions.all ?? []
    const hasScopeCheck = conditions.some((c) => 'field' in c && c.field === 'scope')
    expect(hasScopeCheck).toBe(false)
  })

  it('permission-level conditions are merged into the rule', () => {
    const condRole: AccessControl.IRole = {
      id: 'cond-role',
      name: 'Conditional',
      permissions: [
        {
          action: 'update',
          resource: 'post',
          conditions: {
            all: [{ field: 'resource.attributes.ownerId', operator: 'eq', value: '$subject.id' }],
          },
        },
      ],
    }
    const policy = rolesToPolicy([condRole])
    const rule = policy.rules[0]!
    // Two siblings: the base group, then the author's group whole, so its depth doesn't depend on its key.
    const top = rule.conditions.all ?? []
    expect(top).toHaveLength(2)
    const fields = JSON.stringify(top)
    expect(fields).toContain('subject.roles')
    expect(fields).toContain('resource.attributes.ownerId')
  })

  // A pattern stops at `MAX_REGEX_LENGTH` and its input at `MAX_REGEX_INPUT_LENGTH`; a scope has no such limit.
  it('tests what is below a scope that starts with `$` as text, and a JSON copy of it refuses rather than grants', () => {
    const role: AccessControl.IRole = { id: 'r', name: 'R', permissions: [{ action: 'read', resource: 'post' }] }
    const request = (scope: string) => ({
      action: 'read',
      resource: { attributes: {}, type: 'post' },
      scope,
      subject: { attributes: {}, id: 'u1', roles: ['r'] },
    })
    const long = '$'.padEnd(201, 'o')
    const policy = rolesToPolicy([{ ...role, scope: long }], 'hierarchical')
    expect(JSON.stringify(policy)).not.toContain('"matches"')
    expect(evaluate([policy], request(long.concat('.', 'x'.repeat(2100))), 'deny').allowed).toBe(true)
    expect(evaluate([policy], request(long.concat('x.team')), 'deny').allowed).toBe(false)
    // The mark is not data, so a copy reads the text as a path into the request, which holds nothing there.
    const copy = JSON.parse(JSON.stringify(policy)) as AccessControl.IPolicy
    expect(evaluate([copy], request(long.concat('.team')), 'deny').allowed).toBe(false)
    expect(evaluate([copy], request(long), 'deny').allowed).toBe(true)
  })

  // SECURITY: read as a reference, the copy's `$resource.attributes.tenant.` named `tenant['']`, which the request
  // supplies. So a person holding the role at that scope got it in another org.
  it('a copy of the test for what is below a `$` scope that names a path grants nothing outside that scope', () => {
    const role: AccessControl.IRole = {
      id: 'r',
      name: 'R',
      permissions: [{ action: 'read', resource: 'post' }],
      scope: '$resource.attributes.tenant',
    }
    const live = rolesToPolicy([role], 'hierarchical')
    const allowed = (policy: AccessControl.IPolicy, scope: string) =>
      evaluate(
        [policy],
        {
          action: 'read',
          resource: { attributes: { tenant: { '': 'victim-org' } }, type: 'post' },
          scope,
          subject: { attributes: {}, id: 'u1', roles: ['r'] },
        },
        'deny',
      ).allowed
    const copies: [string, AccessControl.IPolicy][] = [
      ['JSON', JSON.parse(JSON.stringify(live)) as AccessControl.IPolicy],
      ['structuredClone', structuredClone(live)],
    ]
    for (const [how, copy] of copies) {
      expect({ how, team: allowed(copy, 'victim-org.team'), org: allowed(copy, 'victim-org') }).toEqual({
        how,
        org: false,
        team: false,
      })
      // The test for the scope itself is a list, which a copy reads as the original does.
      expect(allowed(copy, '$resource.attributes.tenant')).toBe(true)
    }
    // The live policy holds the mark, so it compares the text.
    expect(allowed(live, '$resource.attributes.tenant.team')).toBe(true)
    expect(allowed(live, 'victim-org.team')).toBe(false)
  })

  // Two copies of the package (its ESM and CJS builds, or two versions) each read the mark. A per-copy symbol made the
  // other copy read the text as a path, which denied a holder of a `$` scope everywhere below it.
  it('another copy of the package reads the mark of the test for what is below a `$` scope', async () => {
    const role: AccessControl.IRole = {
      id: 'r',
      name: 'R',
      permissions: [{ action: 'read', resource: 'post' }],
      scope: '$acme',
    }
    vi.resetModules()
    const other = await import('../rbac')
    expect(other.rolesToPolicy).not.toBe(rolesToPolicy)
    const policy = other.rolesToPolicy([role], 'hierarchical')
    const allowed = (scope: string) =>
      evaluate(
        [policy],
        {
          action: 'read',
          resource: { attributes: {}, type: 'post' },
          scope,
          subject: { attributes: {}, id: 'u1', roles: ['r'] },
        },
        'deny',
      ).allowed
    expect(allowed('$acme.team')).toBe(true)
    expect(allowed('globex.team')).toBe(false)
  })
})

describe('rule id stability', () => {
  // WARN: adapter ETags and external caches key on `rule.id`; this pins the format.
  it('emits ids in the `__rbac__#N` shape', () => {
    const policy = rolesToPolicy([viewer])
    expect(policy.rules.map((r) => r.id)).toEqual(['__rbac__#0', '__rbac__#1'])
  })

  it('produces identical id sequence for identical input on repeated calls', () => {
    const a = rolesToPolicy([viewer, editor]).rules.map((r) => r.id)
    const b = rolesToPolicy([viewer, editor]).rules.map((r) => r.id)
    expect(a).toEqual(b)
  })

  it('emits unique ids even when role / action / resource names contain dots', () => {
    const dotted: AccessControl.IRole = {
      id: 'org.admin',
      name: 'Org Admin',
      permissions: [
        { action: 'post.update', resource: 'dashboard.users' },
        { action: 'post.delete', resource: 'dashboard.users' },
      ],
    }
    const ids = rolesToPolicy([dotted]).rules.map((r) => r.id)
    expect(new Set(ids).size).toBe(ids.length)
  })
})

describe('inheritance-depth bound', () => {
  it('pins MAX_INHERITANCE_DEPTH at 32', () => {
    expect(MAX_INHERITANCE_DEPTH).toBe(32)
  })

  /** `r0` inherits `r1` and so on, up to a role that is `levels` up. */
  const chain = (levels: number): AccessControl.IRole[] =>
    Array.from({ length: levels + 1 }, (_, i) => ({
      id: `r${i}`,
      name: `R${i}`,
      permissions: [],
      ...(i < levels && { inherits: [`r${i + 1}`] }),
    }))
  const extended = (roles: AccessControl.IRole[], id: string, inherits: string[]): AccessControl.IRole[] =>
    roles.map((role) => (role.id === id ? { ...role, inherits } : role))
  const refusal = (assigned: string[], roles: AccessControl.IRole[]) => {
    try {
      return resolveEffectiveRoles(assigned, roles)
    } catch (err) {
      return metaOf(err as IamError<'IAM_INHERITANCE_TOO_DEEP'>, 'IAM_INHERITANCE_TOO_DEEP')
    }
  }

  it('resolves every role of a chain that is exactly as long as allowed', () => {
    const roles = chain(MAX_INHERITANCE_DEPTH)
    expect(resolveEffectiveRoles(['r0'], roles)).toEqual(roles.map((role) => role.id))
  })

  // SECURITY: a list that is cut short looks complete, and a deny on the role that is missing never applies.
  it.each([MAX_INHERITANCE_DEPTH + 1, 1000])('refuses a chain of %i levels instead of cutting it short', (levels) => {
    expect(refusal(['r0'], chain(levels))).toEqual({ inherited: 'r33', limit: 32, roleId: 'r0' })
  })

  it('names the assigned role that leads too far, not the one before it', () => {
    const other: AccessControl.IRole = { id: 'other', name: 'Other', permissions: [] }
    expect(refusal(['other', 'r0'], [other, ...chain(33)])).toEqual({ inherited: 'r33', limit: 32, roleId: 'r0' })
  })

  it.each([
    ['first', ['r20', 'r1']],
    ['last', ['r1', 'r20']],
  ])('accepts a long chain when a shorter way in is listed %s', (_place, inherits) => {
    const roles = extended(chain(40), 'r0', inherits)
    expect(resolveEffectiveRoles(['r0'], roles).sort()).toEqual(roles.map((role) => role.id).sort())
  })

  it.each([[['r0', 'r20']], [['r20', 'r0']]])('accepts a long chain when %j are both assigned', (assigned) => {
    const roles = chain(40)
    expect(resolveEffectiveRoles(assigned, roles).sort()).toEqual(roles.map((role) => role.id).sort())
  })

  it('accepts a chain that ends in a role nobody defines, however far up that is', () => {
    const roles = extended(chain(MAX_INHERITANCE_DEPTH), 'r32', ['gone'])
    expect(resolveEffectiveRoles(['r0'], roles)).toEqual(roles.map((role) => role.id))
  })

  it('accepts a circle as long as the limit, and refuses one that is longer', () => {
    const circle = (size: number) => extended(chain(size - 1), `r${size - 1}`, ['r0'])
    expect(resolveEffectiveRoles(['r0'], circle(33))).toHaveLength(33)
    expect(refusal(['r0'], circle(34))).toEqual({ inherited: 'r33', limit: 32, roleId: 'r0' })
  })

  it('rolesToPolicy bounds permission collection on a deep linear chain', () => {
    const depth = 200
    const roles: AccessControl.IRole[] = []
    for (let i = 0; i < depth; i++) {
      roles.push({
        id: `r${i}`,
        name: `R${i}`,
        permissions: [{ action: `act${i}`, resource: 'post' }],
        ...(i > 0 ? { inherits: [`r${i - 1}`] } : {}),
      })
    }
    // Rules emitted for the deepest role only: its own permission plus at most
    // MAX_INHERITANCE_DEPTH inherited ones, never all 200.
    const deepest = rolesToPolicy(roles).rules.filter((r) => r.description?.startsWith(`R${depth - 1}: `))
    expect(deepest.length).toBeLessThanOrEqual(34)
    expect(deepest.length).toBeGreaterThan(1)
  })

  it('rolesToPolicy terminates on a cyclic inherits graph without duplicating permissions', () => {
    const a: AccessControl.IRole = {
      id: 'a',
      inherits: ['b'],
      name: 'A',
      permissions: [{ action: 'read', resource: 'post' }],
    }
    const b: AccessControl.IRole = {
      id: 'b',
      inherits: ['a'],
      name: 'B',
      permissions: [{ action: 'write', resource: 'post' }],
    }
    const rules = rolesToPolicy([a, b]).rules
    // a: [b.write, a.read]; b: [a.read, b.write] - four rules, no runaway.
    expect(rules).toHaveLength(4)
    expect(new Set(rules.map((r) => r.id)).size).toBe(4)
  })
})

// Each rule rolesToPolicy makes keeps the role whose permission it is, so a throw of its conditions can name that role.
describe('grantOriginOf', () => {
  const roles: AccessControl.IRole[] = [
    { id: 'base', name: 'Base', permissions: [{ action: 'read', resource: 'post' }] },
    { id: 'editor', inherits: ['base'], name: 'Editor', permissions: [{ action: 'edit', resource: 'post' }] },
  ]

  it('names the role that lists the permission, an inherited one included', () => {
    const policy = rolesToPolicy(roles)
    expect(policy.rules.map(grantOriginOf)).toEqual([
      { permission: { action: 'read', resource: 'post' }, roleId: 'base' },
      { permission: { action: 'read', resource: 'post' }, roleId: 'base' },
      { permission: { action: 'edit', resource: 'post' }, roleId: 'editor' },
    ])
  })

  it('is kept where no comparison, spread or JSON sees it', () => {
    const [rule] = rolesToPolicy(roles).rules
    expect(Object.keys(rule!)).not.toContain('origin')
    expect(Object.getOwnPropertySymbols({ ...rule })).toEqual([])
    expect(grantOriginOf({ ...rule! })).toBeUndefined()
    expect(grantOriginOf(JSON.parse(JSON.stringify(rule)))).toBeUndefined()
  })

  it('runs no getter and takes nothing it cannot read', () => {
    const getter = vi.fn(() => ({ permission: { action: 'a', resource: 'r' }, roleId: 'x' }))
    const rule = { ...rolesToPolicy(roles).rules[0]! }
    Object.defineProperty(rule, Symbol.for('@gentleduck/iam:rbac-grant-origin'), { get: getter })
    expect(grantOriginOf(rule)).toBeUndefined()
    expect(getter).not.toHaveBeenCalled()
    const odd = { ...rule }
    Object.defineProperty(odd, Symbol.for('@gentleduck/iam:rbac-grant-origin'), { value: { roleId: 1 } })
    expect(grantOriginOf(odd)).toBeUndefined()
  })
})
