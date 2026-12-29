import { describe, expect, it } from 'vitest'
import * as pkg from '../../../index'
import { matchesScope } from '../../resolve/resolve'
import { enrichSubjectWithScopedRoles, scopeAncestors, scopeCovers } from '../engine.libs'

// `scopeCovers` routes its exact-match arm through `matchesScope`; this pins that the two cannot drift apart.
const DECLARED = ['org-1', 'org-10', 'org-1.team-a', '*', ''] as const
const REQUESTED = [undefined, 'org-1', 'org-10', 'org-1.team-a', 'org-1.team-a.sub', '', 'org'] as const

describe('scopeCovers agrees with matchesScope on the flat axis', () => {
  for (const declared of DECLARED) {
    for (const requested of REQUESTED) {
      it(`declared ${JSON.stringify(declared)} vs request ${JSON.stringify(requested)}`, () => {
        expect(scopeCovers(declared, requested, 'flat')).toBe(matchesScope(declared, requested))
      })
    }
  }
})

describe('hierarchical adds descendants and nothing else', () => {
  it('covers a descendant', () => {
    expect(scopeCovers('org-1', 'org-1.team-a', 'hierarchical')).toBe(true)
    expect(scopeCovers('org-1', 'org-1.team-a', 'flat')).toBe(false)
  })

  it('does not cover a sibling that merely shares a prefix', () => {
    expect(scopeCovers('org-1', 'org-10', 'hierarchical')).toBe(false)
  })

  it('does not walk upward', () => {
    expect(scopeCovers('org-1.team-a', 'org-1', 'hierarchical')).toBe(false)
  })

  it('never grants on an absent request scope', () => {
    expect(scopeCovers('org-1', undefined, 'hierarchical')).toBe(false)
  })

  // Untyped callers pass `null` for "no scope", and a nullable column reads back as one. A throw here denies the
  // whole check, unscoped grants included.
  it.each([null, 7])('never grants on a request scope of %s, and does not throw', (requested) => {
    expect(scopeCovers('org-1', requested as unknown as string, 'hierarchical')).toBe(false)
  })

  // `'*'` reaching `scopeCovers` is global, as `matchesScope` documents.
  it("treats '*' as global in both modes", () => {
    expect(scopeCovers('*', 'anything', 'flat')).toBe(true)
    expect(scopeCovers('*', 'anything', 'hierarchical')).toBe(true)
    expect(scopeCovers('*', undefined, 'flat')).toBe(true)
  })

  it("treats '' as an ordinary scope value, never a wildcard", () => {
    expect(scopeCovers('', 'org-1', 'flat')).toBe(false)
    expect(scopeCovers('', 'org-1', 'hierarchical')).toBe(false)
    expect(scopeCovers('', '', 'flat')).toBe(true)
  })

  // SECURITY: `scopeAncestors` stops before an empty level, so a role assigned at `''` is held nowhere below it. A
  // permission declared at `''` covered `.x` and `.anything`, every scope whose first level an app left empty.
  it("covers '' alone with a declared '', as scopeAncestors reads an assignment there", () => {
    expect(scopeCovers('', '', 'hierarchical')).toBe(true)
    for (const requested of ['.x', '.x.y', '.']) {
      expect(scopeCovers('', requested, 'hierarchical')).toBe(false)
      expect(scopeAncestors(requested)).not.toContain('')
    }
  })
})

// Callers reuse the engine's own scope walk instead of a reimplementation, so these pin identity, not behaviour.
describe('the scope walk is reachable from the package root', () => {
  it('exports the engine own scopeAncestors, not a copy', () => {
    expect(pkg.iamScopeAncestors).toBe(scopeAncestors)
  })

  it('exports the engine own scopeCovers alongside it', () => {
    expect(pkg.iamScopeCovers).toBe(scopeCovers)
  })

  it('walks a dotted scope up to its ancestors, most specific first', () => {
    expect(pkg.iamScopeAncestors('org-1.team-a.repo-3')).toEqual(['org-1.team-a.repo-3', 'org-1.team-a', 'org-1'])
  })

  it('returns a single-element walk for a scope with no ancestors', () => {
    expect(pkg.iamScopeAncestors('org-1')).toEqual(['org-1'])
  })
})

// A misspelt mode was read as flat: `'Hierarchical'` answered as if the app had asked for exact matches.
describe('a scope mode that is neither flat nor hierarchical', () => {
  it.each(['Hierarchical', 'hierarchial', '', undefined])('is refused: %j', (mode) => {
    for (const [declared, requested] of [
      ['org-1', 'org-1.team-a'],
      ['org-1', 'org-1'],
      ['org-1', 'org-2'],
    ]) {
      const covers = () => scopeCovers(declared as string, requested, mode as never)
      expect(covers).toThrow(expect.objectContaining({ code: 'IAM_ENGINE_INVALID_CONFIG' }))
    }
  })
})

// The helpers read a scope a role or a permission declares. The engine reads a grant otherwise: a grant stored at `'*'`
// is held at the scope `'*'` alone, and one at `''` nowhere, so an app's own reach check must not use them for grants.
describe('a grant is not read as the helpers read a declared scope', () => {
  const engineHolds = (grantScope: string, requested: string) =>
    enrichSubjectWithScopedRoles(
      { attributes: {}, id: 'u1', roles: [], scopedRoles: [{ role: 'r', scope: grantScope }] },
      requested,
      'hierarchical',
    ).roles.includes('r')

  it("'*'", () => {
    expect(pkg.iamScopeCovers('*', 'org-1', 'hierarchical')).toBe(true)
    expect(engineHolds('*', 'org-1')).toBe(false)
    expect(engineHolds('*', '*')).toBe(true)
  })

  it("''", () => {
    expect(pkg.iamScopeCovers('', '', 'hierarchical')).toBe(true)
    expect(pkg.iamScopeAncestors('')).toEqual([''])
    expect(engineHolds('', '')).toBe(false)
  })
})
