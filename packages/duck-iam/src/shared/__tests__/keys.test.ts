import { describe, expect, it, vi } from 'vitest'
import type { IamClient } from '../../core/types'
import { iamBuildPermissionKey, iamParsePermissionKey, iamSplitPermissionKey } from '../keys'

describe('iamBuildPermissionKey()', () => {
  it('action:resource', () => {
    expect(iamBuildPermissionKey('read', 'post')).toBe('read:post')
  })

  it('action:resource:resourceId', () => {
    expect(iamBuildPermissionKey('read', 'post', 'post-42')).toBe('read:post:post-42')
  })

  it('scope:action:resource', () => {
    expect(iamBuildPermissionKey('read', 'post', undefined, 'org-1')).toBe('@org-1:read:post')
  })

  it('scope:action:resource:resourceId', () => {
    expect(iamBuildPermissionKey('read', 'post', 'post-42', 'org-1')).toBe('@org-1:read:post:post-42')
  })

  it('handles empty resourceId', () => {
    expect(iamBuildPermissionKey('read', 'post', undefined)).toBe('read:post')
  })

  it('handles both scope and resourceId', () => {
    expect(iamBuildPermissionKey('update', 'post', 'p-1', 'org-1')).toBe('@org-1:update:post:p-1')
  })

  it('escapes `:` in segments so action "post:read" does not collide', () => {
    const a = iamBuildPermissionKey('post:read', 'post')
    const b = iamBuildPermissionKey('post', 'read:post')
    expect(a).not.toBe(b)
    expect(a).toBe('post\\:read:post')
    expect(b).toBe('post:read\\:post')
  })

  it('escapes `\\` in segments to keep the escape sequence unambiguous', () => {
    expect(iamBuildPermissionKey('a\\b', 'c')).toBe('a\\\\b:c')
  })

  // permission-map.mdx says so: no key is built from a number. The clients' can() checks first and denies.
  it('throws a TypeError for a segment that is not text, rather than build a key from it', () => {
    expect(() => iamBuildPermissionKey('delete', 'post', 42 as unknown as string)).toThrow(TypeError)
    expect(() => iamBuildPermissionKey('read', 'post', undefined, 7 as unknown as string)).toThrow(TypeError)
  })
})

describe('iamSplitPermissionKey()', () => {
  it('splits a plain key', () => {
    expect(iamSplitPermissionKey('read:post')).toEqual(['read', 'post'])
  })

  it('splits a scoped key with a resourceId', () => {
    expect(iamSplitPermissionKey('org-1:update:post:p-1')).toEqual(['org-1', 'update', 'post', 'p-1'])
  })

  it('unescapes `\\:` back to a literal `:` instead of splitting on it', () => {
    expect(iamSplitPermissionKey('post\\:read:post')).toEqual(['post:read', 'post'])
  })

  it('unescapes `\\\\` back to a single backslash', () => {
    expect(iamSplitPermissionKey('a\\\\b:c')).toEqual(['a\\b', 'c'])
  })

  it('leaves an unrecognised escape sequence literal', () => {
    // SECURITY: if `\x` became `x`, a crafted key could unescape onto a different permission.
    expect(iamSplitPermissionKey('a\\xb')).toEqual(['a\\xb'])
  })

  it('keeps a trailing lone backslash literal', () => {
    expect(iamSplitPermissionKey('a\\')).toEqual(['a\\'])
  })

  it('preserves empty segments', () => {
    expect(iamSplitPermissionKey('a::b')).toEqual(['a', '', 'b'])
    expect(iamSplitPermissionKey('')).toEqual([''])
  })

  it('round-trips every iamBuildPermissionKey shape', () => {
    const cases: [string, string, string | undefined, string | undefined][] = [
      ['read', 'post', undefined, undefined],
      ['read', 'post', 'p-1', undefined],
      ['read', 'post', undefined, 'org-1'],
      ['read', 'post', 'p-1', 'org-1'],
      ['post:read', 'a\\b', 'p:1', 'org\\:1'],
    ]
    for (const [action, resource, resourceId, scope] of cases) {
      expect(iamParsePermissionKey(iamBuildPermissionKey(action, resource, resourceId, scope))).toEqual({
        action,
        resource,
        resourceId,
        scope,
      })
    }
  })
})

describe('iamBuildPermissionKey - empty-string segments are real segments', () => {
  it('an empty scope does not collapse into the unscoped key', () => {
    expect(iamBuildPermissionKey('read', 'post', undefined, '')).not.toBe(iamBuildPermissionKey('read', 'post'))
    expect(iamBuildPermissionKey('read', 'post', undefined, '')).toBe('@:read:post')
  })

  it('an empty resourceId does not collapse into the type-level key', () => {
    expect(iamBuildPermissionKey('read', 'post', '')).toBe('read:post:')
  })

  it('round-trips through iamSplitPermissionKey', () => {
    expect(iamParsePermissionKey(iamBuildPermissionKey('read', 'post', undefined, ''))).toEqual({
      action: 'read',
      resource: 'post',
      resourceId: undefined,
      scope: '',
    })
    expect(iamParsePermissionKey(iamBuildPermissionKey('read', 'post', ''))).toEqual({
      action: 'read',
      resource: 'post',
      resourceId: '',
      scope: undefined,
    })
  })
})

describe('iamParsePermissionKey - arity is no longer ambiguous', () => {
  it('a scoped key and an id-bearing key never collide', () => {
    const withId = iamBuildPermissionKey('read', 'doc', '42')
    const withScope = iamBuildPermissionKey('doc', '42', undefined, 'read')
    expect(withId).not.toBe(withScope)
    expect(iamParsePermissionKey(withId)).toEqual({
      action: 'read',
      resource: 'doc',
      resourceId: '42',
      scope: undefined,
    })
    expect(iamParsePermissionKey(withScope)).toEqual({
      action: 'doc',
      resource: '42',
      resourceId: undefined,
      scope: 'read',
    })
  })

  it('an action that starts with the scope marker cannot pose as a scope', () => {
    const key = iamBuildPermissionKey('@admin', 'doc')
    expect(iamParsePermissionKey(key)).toEqual({
      action: '@admin',
      resource: 'doc',
      resourceId: undefined,
      scope: undefined,
    })
    expect(iamParsePermissionKey(key)).not.toEqual(
      iamParsePermissionKey(iamBuildPermissionKey('doc', 'x', undefined, 'admin')),
    )
  })

  it('a scope that starts with the marker round-trips', () => {
    expect(iamParsePermissionKey(iamBuildPermissionKey('read', 'doc', undefined, '@org'))?.scope).toBe('@org')
  })

  it('rejects a string that is not a key', () => {
    expect(iamParsePermissionKey('')).toBeNull()
    expect(iamParsePermissionKey('read')).toBeNull()
    expect(iamParsePermissionKey('a:b:c:d:e')).toBeNull()
  })
})

// Each row pairs a `PermissionKey`-typed literal with the builder's output, so drift in either one fails.
describe('iamBuildPermissionKey() output matches IamClient.PermissionKey', () => {
  type Key = IamClient.PermissionKey<'read', 'doc', 'org'>

  it.each([
    ['read:doc', iamBuildPermissionKey('read', 'doc')],
    ['read:doc:d-1', iamBuildPermissionKey('read', 'doc', 'd-1')],
    ['@org:read:doc', iamBuildPermissionKey('read', 'doc', undefined, 'org')],
    ['@org:read:doc:d-1', iamBuildPermissionKey('read', 'doc', 'd-1', 'org')],
  ] satisfies Array<[Key, string]>)('%s', (typed, built) => {
    expect(built).toBe(typed)
  })

  // Control: `satisfies` above only checks the left column, so this pins that
  // the builder is what produced the right one.
  it('a map keyed by the builder is assignable to PartialPermissionMap', () => {
    const map: IamClient.PartialPermissionMap<'read', 'doc', 'org'> = {
      '@org:read:doc': true,
      'read:doc': false,
    }
    expect(Object.keys(map)).toContain(iamBuildPermissionKey('read', 'doc', undefined, 'org'))
  })
})

// PERF: permissions() builds a key for each of up to 1,024 checks, and a batch shares one scope, so a scope holding a
// `:` or a `\` was escaped again for every check, a copy as long as the scope each time.
describe('a scope shared by many keys is escaped once', () => {
  it('escapes the same scope once across a batch of keys', () => {
    const scope = `org:${'x'.repeat(1000)}\\tail`
    const replace = vi.spyOn(String.prototype, 'replace')
    try {
      const keys: string[] = []
      for (let i = 0; i < 100; i++) keys.push(iamBuildPermissionKey('read', 'doc', String(i), scope))
      expect(replace.mock.calls.length).toBeLessThanOrEqual(2)
      expect(new Set(keys).size).toBe(100)
    } finally {
      replace.mockRestore()
    }
  })

  it('control: another scope gets its own escape, and each key parses back to what built it', () => {
    const scopes = ['a:b', 'c\\d', 'a:b', '@lead', 'plain', 'a:b']
    for (const scope of scopes) {
      const key = iamBuildPermissionKey('read', 'doc', '1', scope)
      expect(iamParsePermissionKey(key)).toEqual({ action: 'read', resource: 'doc', resourceId: '1', scope })
    }
  })
})
