import { describe, expect, it, vi } from 'vitest'
import type { IamRequest } from '../../types'
import { enrichSubjectWithScopedRoles } from '../engine.libs'

function subject(roles: string[], scopedRoles?: IamRequest.IScopedRole[]): IamRequest.ISubject {
  return { id: 'user-1', roles, scopedRoles, attributes: {} }
}

describe('enrichSubjectWithScopedRoles', () => {
  it('returns the subject unchanged when scope is undefined', () => {
    const s = subject(['viewer'], [{ role: 'editor', scope: 'org-1' }])
    expect(enrichSubjectWithScopedRoles(s, undefined)).toBe(s)
  })

  it('returns the subject unchanged when there are no scoped roles', () => {
    const s = subject(['viewer'])
    expect(enrichSubjectWithScopedRoles(s, 'org-1')).toBe(s)
  })

  describe("scopeMode: 'flat' (default)", () => {
    it('merges a scoped role on exact scope match', () => {
      const s = subject(['viewer'], [{ role: 'editor', scope: 'org-1' }])
      expect(enrichSubjectWithScopedRoles(s, 'org-1').roles).toEqual(['viewer', 'editor'])
    })

    it('does not merge a scoped role granted at an ancestor scope', () => {
      const s = subject(['viewer'], [{ role: 'editor', scope: 'org-1' }])
      expect(enrichSubjectWithScopedRoles(s, 'org-1.team-2.repo-3').roles).toEqual(['viewer'])
    })

    it('is the default when scopeMode is omitted', () => {
      const s = subject(['viewer'], [{ role: 'editor', scope: 'org-1' }])
      expect(enrichSubjectWithScopedRoles(s, 'org-1.team-2').roles).toEqual(['viewer'])
    })
  })

  describe("scopeMode: 'hierarchical'", () => {
    it('merges a role granted at an ancestor of the request scope', () => {
      const s = subject(['viewer'], [{ role: 'editor', scope: 'org-1' }])
      expect(enrichSubjectWithScopedRoles(s, 'org-1.team-2.repo-3', 'hierarchical').roles).toEqual(['viewer', 'editor'])
    })

    it('unions grants from multiple ancestor levels', () => {
      const s = subject(
        ['viewer'],
        [
          { role: 'org-editor', scope: 'org-1' },
          { role: 'team-admin', scope: 'org-1.team-2' },
        ],
      )
      const enriched = enrichSubjectWithScopedRoles(s, 'org-1.team-2.repo-3', 'hierarchical')
      expect(enriched.roles).toEqual(['viewer', 'org-editor', 'team-admin'])
    })

    it('does not leak a grant from an unrelated org into the walk', () => {
      const s = subject(['viewer'], [{ role: 'editor', scope: 'org-2' }])
      expect(enrichSubjectWithScopedRoles(s, 'org-1.team-2.repo-3', 'hierarchical').roles).toEqual(['viewer'])
    })

    it('does not match a descendant scope of the request scope (ancestors only, not siblings/children)', () => {
      const s = subject(['viewer'], [{ role: 'editor', scope: 'org-1.team-2.repo-3' }])
      expect(enrichSubjectWithScopedRoles(s, 'org-1.team-2', 'hierarchical').roles).toEqual(['viewer'])
    })

    it('degrades to exact match when the request scope has no dots', () => {
      const s = subject(['viewer'], [{ role: 'editor', scope: 'org-1' }])
      expect(enrichSubjectWithScopedRoles(s, 'org-1', 'hierarchical').roles).toEqual(['viewer', 'editor'])
      expect(enrichSubjectWithScopedRoles(s, 'org-2', 'hierarchical').roles).toEqual(['viewer'])
    })

    it('does not double-add a role already present from a base assignment', () => {
      const s = subject(['viewer', 'editor'], [{ role: 'editor', scope: 'org-1' }])
      expect(enrichSubjectWithScopedRoles(s, 'org-1.team-2', 'hierarchical').roles).toEqual(['viewer', 'editor'])
    })
  })

  describe("scopeCombine: 'override' (only under scopeMode: 'hierarchical')", () => {
    it('applies only the most specific matching level, ignoring a broader grant', () => {
      const s = subject(
        ['viewer'],
        [
          { role: 'org-editor', scope: 'org-1' },
          { role: 'repo-restricted', scope: 'org-1.team-2.repo-3' },
        ],
      )
      const enriched = enrichSubjectWithScopedRoles(s, 'org-1.team-2.repo-3', 'hierarchical', 'override')
      expect(enriched.roles).toEqual(['viewer', 'repo-restricted'])
    })

    it('falls through to a broader level when no narrower level has a grant', () => {
      const s = subject(['viewer'], [{ role: 'org-editor', scope: 'org-1' }])
      const enriched = enrichSubjectWithScopedRoles(s, 'org-1.team-2.repo-3', 'hierarchical', 'override')
      expect(enriched.roles).toEqual(['viewer', 'org-editor'])
    })

    it('unions multiple grants at the same winning level', () => {
      const s = subject(
        ['viewer'],
        [
          { role: 'org-editor', scope: 'org-1' },
          { role: 'repo-a', scope: 'org-1.team-2.repo-3' },
          { role: 'repo-b', scope: 'org-1.team-2.repo-3' },
        ],
      )
      const enriched = enrichSubjectWithScopedRoles(s, 'org-1.team-2.repo-3', 'hierarchical', 'override')
      expect(enriched.roles).toEqual(['viewer', 'repo-a', 'repo-b'])
    })

    it('is a no-op under scopeMode: flat (override only affects hierarchical)', () => {
      const s = subject(['viewer'], [{ role: 'editor', scope: 'org-1' }])
      expect(enrichSubjectWithScopedRoles(s, 'org-1', 'flat', 'override').roles).toEqual(['viewer', 'editor'])
    })
  })

  // `IScopedRole.scope` is optional, so an adapter can hand back an unscoped grant.
  // It must never be treated as matching an actual request scope in any mode.
  describe('grant with no scope', () => {
    const s = subject(['viewer'], [{ role: 'editor' }])

    it('is skipped under flat', () => {
      expect(enrichSubjectWithScopedRoles(s, 'org-1')).toBe(s)
    })

    it('is skipped under hierarchical + union', () => {
      expect(enrichSubjectWithScopedRoles(s, 'org-1.team-2', 'hierarchical')).toBe(s)
    })

    it('is skipped under hierarchical + override', () => {
      expect(enrichSubjectWithScopedRoles(s, 'org-1.team-2', 'hierarchical', 'override')).toBe(s)
    })

    it('does not shadow a real ancestor grant under override', () => {
      const mixed = subject(['viewer'], [{ role: 'ghost' }, { role: 'org-editor', scope: 'org-1' }])
      const enriched = enrichSubjectWithScopedRoles(mixed, 'org-1.team-2', 'hierarchical', 'override')
      expect(enriched.roles).toEqual(['viewer', 'org-editor'])
    })
  })
})

// SECURITY: under hierarchical union every ancestor of the request scope was made a string and hashed into a set. On
// Bun that costs the square of the scope's length, seconds for one request scope of many levels. Each grant is now
// tested against the request scope instead, with the same answer as the ancestor walk.
describe('hierarchical union with a deep request scope', () => {
  const ROWS = ['a', 'a.', 'a.b', 'a..b', '.', '.a', '', '*', 'a.b.', 'b', 'a.bc', 'ab']
  const SCOPES = ['a.b', 'a..b', 'a.b.', '.a', '..a', 'a.b.c', 'a', 'a.bc.d', 'ab.c', '*', '*.a']

  /** The scope and each ancestor, as the walk the engine documents makes them. */
  function walk(scope: string): string[] {
    const out = [scope]
    for (let dot = scope.lastIndexOf('.'); dot > 0; dot = scope.lastIndexOf('.', dot - 1)) out.push(scope.slice(0, dot))
    return out
  }

  it.each(SCOPES)('holds at %j the grants made at the scope or one of its ancestors, and no others', (scope) => {
    const rows = ROWS.map((at, i) => ({ role: `r${i}`, scope: at }))
    const held = enrichSubjectWithScopedRoles(subject([], rows), scope, 'hierarchical', 'union').roles
    const ancestors = new Set(walk(scope))
    expect(held).toEqual(rows.filter((row) => ancestors.has(row.scope)).map((row) => row.role))
  })

  it.each(SCOPES)(
    'holds at %j under override the grants of the nearest level that holds one, and no others',
    (scope) => {
      const rows = ROWS.map((at, i) => ({ role: `r${i}`, scope: at }))
      const enriched = enrichSubjectWithScopedRoles(subject([], rows), scope, 'hierarchical', 'override')
      const level = walk(scope).find((at) => rows.some((row) => row.scope === at))
      const expected = rows.filter((row) => row.scope === level)
      expect(enriched.roles).toEqual(expected.map((row) => row.role))
      expect(enriched.grants ?? []).toEqual(expected)
    },
  )

  it.each(['union', 'override'] as const)('makes no string per level of the request scope under %s', (combine) => {
    const scope = Array.from({ length: 2_000 }, (_, i) => `l${i % 10}`).join('.')
    const s = subject(['viewer'], [{ role: 'editor', scope: 'l0.l1' }])
    const slice = vi.spyOn(String.prototype, 'slice')
    try {
      expect(enrichSubjectWithScopedRoles(s, scope, 'hierarchical', combine).roles).toEqual(['viewer', 'editor'])
      expect(slice.mock.calls.length).toBeLessThan(10)
    } finally {
      slice.mockRestore()
    }
  })
})

// `subject.grants` holds the grants whose roles are merged, so a condition that reads a grant by its place reads one
// held at the request's scope. In `subject.scopedRoles` the same place may hold a grant of another tenant.
describe('the grants held at the scope', () => {
  const rows: IamRequest.IScopedRole[] = [
    { attributes: { n: 0 }, role: 'owner', scope: 'personal' },
    { attributes: { n: 1 }, role: 'member', scope: 'org-1' },
    { attributes: { n: 2 }, role: 'editor', scope: 'org-1.team-2' },
    { attributes: { n: 3 }, role: 'viewer', scope: 'org-2' },
    { attributes: { n: 4 }, role: 'viewer', scope: 'org-1.team-2' },
  ]
  const at = (...indexes: number[]) => indexes.map((i) => rows[i])

  it.each([
    ['flat', 'union', 'org-1', at(1)],
    ['flat', 'union', 'org-1.team-2', at(2, 4)],
    ['flat', 'union', 'org-1.team-2.repo-3', []],
    ['flat', 'union', 'org-2', at(3)],
    ['hierarchical', 'union', 'org-1.team-2', at(1, 2, 4)],
    ['hierarchical', 'union', 'org-1.team-2.repo-3', at(1, 2, 4)],
    ['hierarchical', 'override', 'org-1.team-2.repo-3', at(2, 4)],
    ['hierarchical', 'override', 'org-1.team-3', at(1)],
    ['hierarchical', 'union', 'personal.x', at(0)],
  ] as const)('under %s and %s at %s, in the order of the scoped roles', (mode, combine, scope, expected) => {
    const s = subject(['viewer'], rows)
    const enriched = enrichSubjectWithScopedRoles(s, scope, mode, combine)
    expect(enriched.grants ?? []).toEqual(expected)
    // Each grant is the one in the scoped roles, which are kept as they are.
    for (const grant of enriched.grants ?? []) expect(rows).toContain(grant)
    expect(enriched.scopedRoles).toBe(rows)
  })

  it('leaves the subject as it is with no scope, or none held there, and so its grants', () => {
    const s = { ...subject(['viewer'], rows), grants: [] }
    expect(enrichSubjectWithScopedRoles(s, undefined)).toBe(s)
    expect(enrichSubjectWithScopedRoles(s, '')).toBe(s)
    expect(enrichSubjectWithScopedRoles(s, 'org-3')).toBe(s)
  })

  it('replaces the grants the subject held', () => {
    const forged = [{ attributes: { n: 9 }, role: 'admin', scope: 'org-1' }]
    const enriched = enrichSubjectWithScopedRoles({ ...subject([], rows), grants: forged }, 'org-1')
    expect(enriched.grants).toEqual(at(1))
    expect(enriched.roles).toEqual(['member'])
  })

  it('sets them on the copy of a subject of a class, as its roles', () => {
    class Person {
      readonly attributes = {}
      readonly id = 'user-1'
      readonly roles = ['viewer']
      readonly scopedRoles = rows
    }
    const enriched = enrichSubjectWithScopedRoles(new Person(), 'org-2')
    expect(enriched.grants).toEqual(at(3))
    expect(enriched.roles).toEqual(['viewer'])
    expect(enriched.id).toBe('user-1')
  })
})
