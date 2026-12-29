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

  it('makes no string per level of the request scope', () => {
    const scope = Array.from({ length: 2_000 }, (_, i) => `l${i % 10}`).join('.')
    const s = subject(['viewer'], [{ role: 'editor', scope: 'l0.l1' }])
    const slice = vi.spyOn(String.prototype, 'slice')
    try {
      expect(enrichSubjectWithScopedRoles(s, scope, 'hierarchical', 'union').roles).toEqual(['viewer', 'editor'])
      expect(slice.mock.calls.length).toBeLessThan(10)
    } finally {
      slice.mockRestore()
    }
  })
})
