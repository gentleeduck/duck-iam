import { describe, expect, it } from 'vitest'
import type { AccessControl } from '../../../types'
import { CellKind, compileTable } from '../compiled.compile'
import { lookup } from '../compiled.lookup'
import type { CompiledTable } from '../compiled.types'

const roles: AccessControl.IRole[] = [
  { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
  { id: 'editor', name: 'Editor', inherits: ['viewer'], permissions: [{ action: 'update', resource: 'post' }] },
]

/** Whether the table's bit for `roleId` is set at `(action, resource)`. */
function isGrantedOutright(t: CompiledTable, roleId: string, action: string, resource: string): boolean {
  const row = t.allowRow[t.actionId.get(action)! * t.nResources + t.resourceId.get(resource)!]!
  const role = t.roleId.get(roleId)!
  return row !== -1 && (t.allow[row * t.words + (role >> 5)]! & (1 << (role & 31))) !== 0
}

const policies: AccessControl.IPolicy[] = [
  {
    id: 'public',
    name: 'Public',
    algorithm: 'deny-overrides',
    rules: [
      {
        id: 'pub-read',
        effect: 'allow',
        priority: 0,
        actions: ['read'],
        resources: ['comment'],
        conditions: { all: [] },
      },
    ],
  },
]

describe('compileTable: basic classification', () => {
  it('compiles a role permission into the RBAC grant mask, and no kind: RBAC is a separate vote', () => {
    const t = compileTable(roles, policies, 'allow-overrides')
    const idx = t.actionId.get('read')! * t.nResources + t.resourceId.get('post')!
    expect(t.kind[idx]).toBe(CellKind.NONE)
    expect(isGrantedOutright(t, 'viewer', 'read', 'post')).toBe(true)
  })

  it("closes role inheritance: editor holds viewer's grant too", () => {
    const t = compileTable(roles, policies, 'allow-overrides')
    expect(isGrantedOutright(t, 'editor', 'read', 'post')).toBe(true)
    expect(isGrantedOutright(t, 'viewer', 'update', 'post')).toBe(false)
  })

  it('compiles an unconditional ABAC allow rule to CONST_ALLOW', () => {
    const t = compileTable(roles, policies, 'allow-overrides')
    const idx = t.actionId.get('read')! * t.nResources + t.resourceId.get('comment')!
    expect(t.kind[idx]).toBe(CellKind.CONST_ALLOW)
  })

  it('marks a cell no rule or permission mentions as NONE', () => {
    const t = compileTable(roles, policies, 'allow-overrides')
    const idx = t.actionId.get('update')! * t.nResources + t.resourceId.get('comment')!
    expect(t.kind[idx]).toBe(CellKind.NONE)
  })

  // Settled at compile time only while every rule on the cell says the same thing without asking.
  it.each([
    ['allow', CellKind.CONST_ALLOW],
    ['allow allow', CellKind.CONST_ALLOW],
    ['deny', CellKind.CONST_DENY],
    ['deny deny', CellKind.CONST_DENY],
    ['allow deny', CellKind.DYNAMIC],
    ['deny allow', CellKind.DYNAMIC],
    ['allow deny allow', CellKind.DYNAMIC],
    ['allow-if', CellKind.DYNAMIC],
    ['deny-if', CellKind.DYNAMIC],
    ['allow allow-if', CellKind.DYNAMIC],
    ['deny-if deny', CellKind.DYNAMIC],
    ['allow-if deny allow', CellKind.DYNAMIC],
  ])('the rules %s give their cell the right kind, in one policy or in one each', (effects, kind) => {
    const rules = effects.split(' ').map(
      (word, i): AccessControl.IRule => ({
        actions: ['read'],
        conditions: { all: word.endsWith('-if') ? [{ field: 'action', operator: 'eq', value: 'read' }] : [] },
        effect: word.startsWith('allow') ? 'allow' : 'deny',
        id: `r${i}`,
        priority: 0,
        resources: ['post'],
      }),
    )
    const policyOf = (id: string, own: AccessControl.IRule[]): AccessControl.IPolicy => ({
      algorithm: 'deny-overrides',
      id,
      name: id,
      rules: own,
    })
    expect(compileTable([], [policyOf('p', rules)], 'and').kind[0]).toBe(kind)
    const each = rules.map((rule, i) => policyOf(`p${i}`, [rule]))
    expect(compileTable([], each, 'and').kind[0]).toBe(kind)
  })

  it('conflicting allow/deny cells become DYNAMIC with both rules represented', () => {
    const conflictRoles: AccessControl.IRole[] = [{ id: 'viewer', name: 'Viewer', permissions: [] }]
    const conflictPolicies: AccessControl.IPolicy[] = [
      {
        id: 'conflict',
        name: 'Conflict',
        algorithm: 'deny-overrides',
        rules: [
          { id: 'r1', effect: 'allow', priority: 0, actions: ['read'], resources: ['secret'], conditions: { all: [] } },
          { id: 'r2', effect: 'deny', priority: 0, actions: ['read'], resources: ['secret'], conditions: { all: [] } },
        ],
      },
    ]
    const t = compileTable(conflictRoles, conflictPolicies, 'allow-overrides')
    const idx = t.actionId.get('read')! * t.nResources + t.resourceId.get('secret')!
    expect(t.kind[idx]).toBe(CellKind.DYNAMIC)
    const groups = t.dynamic[idx]!
    expect(groups).toHaveLength(1)
    expect(groups[0]!.rules.map((r) => r.id).sort()).toEqual(['r1', 'r2'])
  })

  it.each([{ actions: ['*'] }, { actions: ['read', 'post:*'] }, { resources: ['org.*', 'comment'] }])(
    'a policy with a wildcard among its targets, %j, is fully residual (excluded from the universe)',
    (targets) => {
      const t = compileTable([], [{ ...policies[0]!, id: 'targeted', targets }], 'and')
      expect(t.actionId.has('read')).toBe(false)
      expect(t.residualPolicies.map((p) => p.id)).toContain('targeted')
    },
  )

  // Only the two algorithms that rank by priority read it, and they refuse one that is not a number.
  it.each([
    ['first-match', 1, true],
    ['highest-priority', 1, true],
    ['deny-overrides', Number.NaN, true],
    ['allow-overrides', Number.NaN, true],
    ['first-match', Number.NaN, false],
    ['highest-priority', Number.NaN, false],
  ] as const)('a %s policy with a rule of priority %s: in the table, %s', (algorithm, priority, inTable) => {
    const rules = [{ ...policies[0]!.rules[0]!, priority }]
    const t = compileTable([], [{ ...policies[0]!, algorithm, rules }], 'and')
    expect(t.residualPolicies).toHaveLength(inTable ? 0 : 1)
    expect(t.actionId.has('read')).toBe(inTable)
  })

  it('a literal action target that permits the rule compiles in as flat, not residual', () => {
    // policies[0]'s rule is actions:['read'], resources:['comment'] - the target permits 'read'.
    const targeted: AccessControl.IPolicy[] = [{ ...policies[0]!, id: 'targeted', targets: { actions: ['read'] } }]
    const t = compileTable([], targeted, 'and')
    expect(t.residualPolicies.map((p) => p.id)).not.toContain('targeted')
    const idx = t.actionId.get('read')! * t.nResources + t.resourceId.get('comment')!
    expect(t.kind[idx]).toBe(CellKind.CONST_ALLOW)
  })

  it("a literal target that excludes the rule's own action compiles in but leaves that cell NONE", () => {
    // policies[0]'s rule action is 'read' - a target of only 'update' permits none of it.
    const targeted: AccessControl.IPolicy[] = [{ ...policies[0]!, id: 'targeted', targets: { actions: ['update'] } }]
    const t = compileTable([], targeted, 'and')
    expect(t.residualPolicies.map((p) => p.id)).not.toContain('targeted')
    const idx = t.actionId.get('read')! * t.nResources + t.resourceId.get('comment')!
    expect(t.kind[idx]).toBe(CellKind.NONE)
  })

  it('a literal resource target that permits the rule compiles in as flat, not residual', () => {
    const targeted: AccessControl.IPolicy[] = [{ ...policies[0]!, id: 'targeted', targets: { resources: ['comment'] } }]
    const t = compileTable([], targeted, 'and')
    expect(t.residualPolicies.map((p) => p.id)).not.toContain('targeted')
    const idx = t.actionId.get('read')! * t.nResources + t.resourceId.get('comment')!
    expect(t.kind[idx]).toBe(CellKind.CONST_ALLOW)
  })

  // A cell answers for the whole policy, so one rule that fits no cell keeps all of them out, wherever it stands.
  it.each<[name: string, odd: Partial<AccessControl.IRule>]>([
    ['a wildcard action', { actions: ['post:*'] }],
    ['a wildcard action after another', { actions: ['read', 'post:*'] }],
    ['a wildcard action before another', { actions: ['post:*', 'read'] }],
    ['a wildcard resource', { resources: ['org.*'] }],
    ['a wildcard resource after another', { resources: ['comment', 'org.*'] }],
    ['a wildcard resource before another', { resources: ['org.*', 'comment'] }],
    ['an unknown effect', { effect: 'maybe' as AccessControl.Effect }],
    ['a priority that is not a number', { priority: Number.NaN }],
  ])('%s in any one rule makes the whole policy residual, not silently inert', (_name, odd) => {
    const rule = policies[0]!.rules[0]!
    for (const at of [0, 1, 2]) {
      const rules = [0, 1, 2].map((i) => ({ ...rule, id: `r${i}`, ...(i === at && odd) }))
      const t = compileTable([], [{ ...policies[0]!, algorithm: 'first-match', rules }], 'and')
      expect(t.residualPolicies, `rule ${at}`).toHaveLength(1)
      expect([...t.actionId.keys(), ...t.resourceId.keys()], `rule ${at}`).toEqual([])
    }
  })
})

describe('compileTable: role scope/conditions compile into rbacDynamic (literal action+resource, not wildcarded)', () => {
  it('a permission with conditions gets a cell and lands in rbacDynamic, not rbacWildcard', () => {
    const conditionalRoles: AccessControl.IRole[] = [
      {
        id: 'owner',
        name: 'Owner',
        permissions: [
          {
            action: 'update',
            resource: 'post',
            conditions: { all: [{ field: 'subject.id', operator: 'eq', value: '$resource.attributes.ownerId' }] },
          },
        ],
      },
    ]
    const t = compileTable(conditionalRoles, [], 'and')
    expect(t.actionId.has('update')).toBe(true)
    expect(t.rbacWildcard.places).toBe(0)
    const idx = t.actionId.get('update')! * t.nResources + t.resourceId.get('post')!
    const grants = t.rbacDynamic[idx]!.get('owner')!
    expect(grants).toHaveLength(1)
    expect(grants[0]!.conditions).toBeDefined()
    expect(grants[0]!.scope).toBeUndefined()
  })

  it('a permission with a scope gets a cell and lands in rbacDynamic, not rbacWildcard', () => {
    const scopedRoles: AccessControl.IRole[] = [
      { id: 'org-admin', name: 'Org Admin', permissions: [{ action: 'update', resource: 'org', scope: 'org-1' }] },
    ]
    const t = compileTable(scopedRoles, [], 'and')
    expect(t.actionId.has('update')).toBe(true)
    expect(t.rbacWildcard.places).toBe(0)
    const idx = t.actionId.get('update')! * t.nResources + t.resourceId.get('org')!
    const grants = t.rbacDynamic[idx]!.get('org-admin')!
    expect(grants).toHaveLength(1)
    expect(grants[0]!.scope).toBe('org-1')
    expect(grants[0]!.conditions).toBeUndefined()
  })

  it('a plain permission (no scope/conditions) still takes the fast mask path, not rbacDynamic', () => {
    const t = compileTable(roles, [], 'and')
    expect(t.actionId.has('read')).toBe(true)
    expect(t.rbacWildcard.places).toBe(0)
    const idx = t.actionId.get('read')! * t.nResources + t.resourceId.get('post')!
    expect(t.rbacDynamic[idx]).toBeUndefined()
  })

  it.each([{ all: [] }, { none: [] }])(
    'conditions that are always true, %j, make it a plain permission',
    (conditions) => {
      const always = [{ id: 'r', name: 'R', permissions: [{ action: 'read', conditions, resource: 'post' }] }]
      const t = compileTable(always, [], 'and')
      expect(isGrantedOutright(t, 'r', 'read', 'post')).toBe(true)
      expect(t.rbacDynamic[0]).toBeUndefined()
    },
  )

  it('a wildcarded permission has no cell, and is filed by its patterns under every role that holds it', () => {
    const wildRoles: AccessControl.IRole[] = [
      { id: 'super', name: 'Super', permissions: [{ action: '*', resource: 'org.*', scope: 'org-1' }] },
      { id: 'root', inherits: ['super'], name: 'Root', permissions: [] },
      { id: 'other', name: 'Other', permissions: [{ action: 'read', resource: '*' }] },
    ]
    const t = compileTable(wildRoles, [], 'and')
    expect(t.actionId.size + t.resourceId.size).toBe(0)
    // Place 0 is `*`, place 1 the name itself, place 2 the one prefix length there is.
    expect([...t.rbacWildcard.at(0, 'update')!.get('org.*')!.keys()]).toEqual(['super', 'root'])
    expect([...t.rbacWildcard.at(1, 'read')!.get('*')!.keys()]).toEqual(['other'])
    expect([0, 1, 2].map((place) => t.rbacWildcardResources.at(place, 'org.team'))).toEqual(['*', undefined, 'org.*'])
  })

  it('an rbacDynamic grant is listed under every role that has or inherits it', () => {
    const inheritedRoles: AccessControl.IRole[] = [
      { id: 'base', name: 'Base', permissions: [{ action: 'update', resource: 'org', scope: 'org-1' }] },
      { id: 'child', name: 'Child', inherits: ['base'], permissions: [] },
    ]
    const t = compileTable(inheritedRoles, [], 'and')
    const idx = t.actionId.get('update')! * t.nResources + t.resourceId.get('org')!
    const grants = t.rbacDynamic[idx]!
    expect([...grants.keys()].sort()).toEqual(['base', 'child'])
    expect(grants.get('child')![0]).toBe(grants.get('base')![0])
  })

  it('rbacDynamic grants from different roles at the same cell each carry their own scope', () => {
    const multiRoles: AccessControl.IRole[] = [
      { id: 'org1-admin', name: 'Org1 Admin', permissions: [{ action: 'update', resource: 'org', scope: 'org-1' }] },
      { id: 'org2-admin', name: 'Org2 Admin', permissions: [{ action: 'update', resource: 'org', scope: 'org-2' }] },
    ]
    const t = compileTable(multiRoles, [], 'and')
    const idx = t.actionId.get('update')! * t.nResources + t.resourceId.get('org')!
    expect(t.rbacDynamic[idx]!.get('org1-admin')!.map((g) => g.scope)).toEqual(['org-1'])
    expect(t.rbacDynamic[idx]!.get('org2-admin')!.map((g) => g.scope)).toEqual(['org-2'])
  })
})

describe('compileTable: a wildcarded role permission is never a residual policy (RBAC is one vote, see compiled.lookup)', () => {
  it('a table with only wildcarded role permissions has no residual policies', () => {
    const wildRoles: AccessControl.IRole[] = [
      { id: 'super', name: 'Super', permissions: [{ action: '*', resource: 'post' }] },
    ]
    const t = compileTable(wildRoles, [], 'and')
    expect(t.residualPolicies).toHaveLength(0)
  })
})

describe('compileTable: inheritance', () => {
  // Two roles a level, and each inherits both of the next. Path by path, 30 levels would never end.
  it('reads a role once for each role that reaches it, however many paths lead there', () => {
    const count = 24
    let reads = 0
    const diamonds = Array.from(
      { length: count },
      (_, i): AccessControl.IRole => ({
        id: `role-${i}`,
        get inherits() {
          reads++
          const next = i - (i % 2) + 2
          return next < count ? [`role-${next}`, `role-${next + 1}`] : []
        },
        name: `Role ${i}`,
        permissions: i === count - 1 ? [{ action: 'read', resource: 'post' }] : [],
      }),
    )
    const t = compileTable(diamonds, [], 'and')
    expect(isGrantedOutright(t, 'role-0', 'read', 'post')).toBe(true)
    expect(isGrantedOutright(t, 'role-22', 'read', 'post')).toBe(false)
    expect(reads).toBeLessThan(count * count)
  })

  it.each([
    ['a role nothing defines', 'ghost'],
    ['the role itself', 'holder'],
    ['a role it has already', 'near'],
  ])('%s among the parents of a role does not hide the ones after it', (_name, passedOver) => {
    const roles: AccessControl.IRole[] = [
      { id: 'near', name: 'Near', permissions: [] },
      { id: 'far', name: 'Far', permissions: [{ action: 'read', resource: 'post' }] },
      { id: 'holder', inherits: ['near', passedOver, 'far'], name: 'Holder', permissions: [] },
    ]
    expect(isGrantedOutright(compileTable(roles, [], 'and'), 'holder', 'read', 'post')).toBe(true)
  })
})

describe('compileTable: the size of the grant masks', () => {
  const countOf = (count: number): AccessControl.IRole[] =>
    Array.from({ length: count }, (_, i) => ({
      id: `role-${i}`,
      name: `Role ${i}`,
      permissions: i === 0 ? [{ action: 'read', resource: 'post' }] : [],
    }))

  it.each([
    [1, 1],
    [32, 1],
    [33, 2],
    [64, 2],
    [65, 3],
    [10_000, 313],
  ])('%i roles take %i words a row', (count, words) => {
    const t = compileTable(countOf(count), [], 'and')
    expect(t.words).toBe(words)
    expect(t.allow).toHaveLength(words)
  })

  it('only a cell some role grants outright has a row', () => {
    const t = compileTable(
      [
        ...countOf(1),
        { id: 'org-admin', name: 'A', permissions: [{ action: 'update', resource: 'org', scope: 'o1' }] },
      ],
      policies,
      'and',
    )
    const rowOf = (action: string, resource: string): number =>
      t.allowRow[t.actionId.get(action)! * t.nResources + t.resourceId.get(resource)!]!
    expect(rowOf('read', 'post')).toBe(0)
    expect(rowOf('update', 'org')).toBe(-1) // scoped, so it is in rbacDynamic
    expect(rowOf('read', 'comment')).toBe(-1) // an ABAC policy's, not a role's
  })
})

// A rule that named one action or resource twice filed itself twice in the cell, so its conditions ran once per
// repeat: up to 992 times a check for a stored rule at the size caps.
describe('a rule that repeats an action or a resource', () => {
  it('is filed once in its cell, so its conditions run once a check', () => {
    const repeated: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'p',
      name: 'P',
      rules: [
        {
          actions: ['read', 'read', 'read'],
          conditions: { all: [{ field: 'subject.attributes.level', operator: 'gt', value: 1 }] },
          effect: 'allow',
          id: 'r',
          priority: 0,
          resources: ['post', 'post'],
        },
      ],
    }
    const t = compileTable([], [repeated], 'and')
    const groups = t.dynamic[t.actionId.get('read')! * t.nResources + t.resourceId.get('post')!]
    expect(groups?.map((g) => g.rules.length)).toEqual([1])
    let reads = 0
    const attributes = {
      get level() {
        reads++
        return 3
      },
    }
    const req = {
      action: 'read',
      resource: { attributes: {}, type: 'post' },
      subject: { attributes, id: 'u', roles: [] },
    }
    expect(lookup(t, 'read', 'post', req)).toBe(true)
    expect(reads).toBe(1)
  })
})

// Each pair of a rule was tested against the whole of targets.actions and targets.resources, so a policy with long
// lists took seconds to build, and blocked the process while it did.
describe('a policy with long targets lists', () => {
  it('builds in time linear in the lists', () => {
    const names = (prefix: string, n: number) => Array.from({ length: n }, (_, i) => `${prefix}${i}`)
    const actions = names('a', 20_000)
    const wide: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'wide',
      name: 'Wide',
      rules: [{ actions, conditions: { all: [] }, effect: 'allow', id: 'r', priority: 0, resources: ['post'] }],
      targets: { actions: [...actions].reverse(), resources: names('r', 20_000).concat('post') },
    }
    const start = performance.now()
    const t = compileTable([], [wide], 'and')
    expect(performance.now() - start).toBeLessThan(500)
    expect(t.kind[t.actionId.get('a1')! * t.nResources + t.resourceId.get('post')!]).toBe(CellKind.CONST_ALLOW)
  })
})
