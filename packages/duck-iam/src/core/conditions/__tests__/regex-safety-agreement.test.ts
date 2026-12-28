import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../engine'
import type { AccessControl } from '../../types'
import { detectCatastrophicRegex, evalMatchesOp, getCachedRegex } from '../conditions.libs'

/** Validate-time and evaluate-time must refuse the same patterns, or an imported deny rule never matches. */
const SYNTACTICALLY_VALID = [
  '^admin$',
  'curl',
  '(https?)://example',
  '(https?)*',
  '(foo|bar)+',
  '(a+)+',
  '(a*)*',
  '(a|aa)+',
  '\\d{4}-\\d{2}',
  'a{1,2000}',
  '(\\w+)\\1+',
  '(?=(a+)+)b',
  'a*b*c*d*e*f*',
  '[a-z]+@[a-z]+',
]

describe('regex safety: one predicate, two call sites', () => {
  it.each(SYNTACTICALLY_VALID)('agrees on %s', (pattern) => {
    const safe = detectCatastrophicRegex(pattern).safe
    expect(getCachedRegex(pattern, new Map()) !== null).toBe(safe)
  })

  it('refuses the shapes the naive nested-quantifier check used to miss', () => {
    expect(detectCatastrophicRegex('(\\w+)\\1+').safe).toBe(false)
    expect(detectCatastrophicRegex('(?=(a+)+)b').safe).toBe(false)
    expect(detectCatastrophicRegex('a{1,2000}').safe).toBe(false)
  })

  it('accepts the shape the naive check used to wrongly refuse', () => {
    expect(detectCatastrophicRegex('(https?)*').safe).toBe(true)
    expect(getCachedRegex('(https?)*', new Map())).not.toBeNull()
    expect(evalMatchesOp('https', '(https?)*', new Map())).toBe(true)
  })

  it('a refused pattern is never cached', () => {
    const cache = new Map<string, RegExp>()
    expect(getCachedRegex('(a+)+', cache)).toBeNull()
    expect(cache.size).toBe(0)
  })
})

// SECURITY: V8 before 15.0 (Node 25, Cloudflare Workers, Chrome 148) reads a class in a later branch of an `(?i:` group
// with the case told apart, and older V8 reads more of it so, while JavaScriptCore and V8 15 apply the flag to every
// branch. So a deny on `^(?i:admin|[a-z]+-ops)$` was skipped for `DEV-OPS` on some runtimes and not on others, and
// `^(?i:x|[^A-Z])$` matched `q`. Deno, and Node 25 once it has compiled about 17,000 patterns, also read a group of one
// branch with the case told apart, which the rewrite into one group per branch relied on. The guard and
// `validatePolicy` admitted every one of them.
describe('a modifier group that names i is refused on every runtime', () => {
  const MISREAD = [
    String.raw`^(?i:admin|[a-z]+-ops)$`,
    String.raw`^(?i:admin|dev)$`,
    String.raw`^(?i:[a-z]+-ops|admin)$`,
    String.raw`^(?i:(?:x|[a-z]))$`,
    String.raw`^(?i:x|(?=[a-z]).)$`,
    String.raw`^(?i:x|y[a-z])$`,
    String.raw`^(?i:x|[^A-Z])$`,
    String.raw`^(?is:x|[a-z])$`,
    String.raw`^(?i-s:x|[a-z])$`,
    String.raw`^(?m:a(?i:b|[c-d]))$`,
    // One branch: the rewrite the reason used to give, and the groups it was made of.
    String.raw`^(?:(?i:admin)|(?i:[a-z]+-ops))$`,
    String.raw`^(?:(?i:x)|(?i:[a-z]))$`,
    String.raw`^(?i:admin)$`,
    String.raw`^(?i:[a-z]+-ops)$`,
    String.raw`(?i:^admin-)`,
    String.raw`^(?i:a\|b)$`,
    String.raw`^(?i:[|])$`,
    String.raw`^(?-i:admin)$`,
  ]

  it.each(MISREAD)('%s', (pattern) => {
    const result = detectCatastrophicRegex(pattern)
    expect(result.safe).toBe(false)
    expect(result.reason).toMatch(/^a modifier group that names `i`/)
    expect(result.reason).toContain('write both cases out, as `^[Aa][Dd][Mm][Ii][Nn]$`')
    expect(getCachedRegex(pattern, new Map())).toBeNull()
  })

  it.each([
    String.raw`^[Aa][Dd][Mm][Ii][Nn]$`,
    String.raw`^(?:[Aa]dmin|[a-zA-Z]+-[Oo][Pp][Ss])$`,
    String.raw`^(?m:a|b)$`,
    String.raw`^(?s:a.b)$`,
    String.raw`^(admin|[a-z]+-ops)$`,
  ])('CONTROL: %s is still accepted', (pattern) => {
    expect(detectCatastrophicRegex(pattern)).toEqual({ safe: true })
  })

  it('CONTROL: both cases written out read the same on every runtime', () => {
    const rewrite = new RegExp(String.raw`^(?:[Aa][Dd][Mm][Ii][Nn]|[a-zA-Z]+-[Oo][Pp][Ss])$`)
    expect(['ADMIN', 'admin', 'DEV-OPS', 'dev-ops', 'dev', 'x-OPS-y'].map((team) => rewrite.test(team))).toEqual([
      true,
      true,
      true,
      true,
      false,
      false,
    ])
  })

  it('a deny with a group of one branch denies every request, whatever the runtime reads', async () => {
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'admins',
      name: 'admins may not delete',
      rules: [
        { actions: ['delete'], conditions: { all: [] }, effect: 'allow', id: 'base', priority: 0, resources: ['post'] },
        {
          actions: ['delete'],
          conditions: { all: [{ field: 'subject.attributes.team', operator: 'matches', value: '^(?i:admin)$' }] },
          effect: 'deny',
          id: 'admins',
          priority: 0,
          resources: ['post'],
        },
      ],
    }
    const adapter = new IamMemoryAdapter({
      attributes: { alice: { team: 'writers' }, root: { team: 'ADMIN' } },
      policies: [policy],
    })
    const engine = new IamEngine({ adapter, cacheTTL: 0 })
    const post = { attributes: {}, id: 'p', type: 'post' }
    expect([await engine.can('root', 'delete', post), await engine.can('alice', 'delete', post)]).toEqual([
      false,
      false,
    ])
  })

  it('a deny written so denies every request, and no longer only where the runtime reads it right', async () => {
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'ops',
      name: 'admins and ops may not delete',
      rules: [
        { actions: ['delete'], conditions: { all: [] }, effect: 'allow', id: 'base', priority: 0, resources: ['post'] },
        {
          actions: ['delete'],
          conditions: {
            all: [
              { field: 'subject.attributes.team', operator: 'matches', value: String.raw`^(?i:admin|[a-z]+-ops)$` },
            ],
          },
          effect: 'deny',
          id: 'ops',
          priority: 0,
          resources: ['post'],
        },
      ],
    }
    const adapter = new IamMemoryAdapter({
      attributes: { alice: { team: 'writers' }, ops: { team: 'DEV-OPS' } },
      policies: [policy],
    })
    const engine = new IamEngine({ adapter, cacheTTL: 0 })
    const post = { attributes: {}, id: 'p', type: 'post' }
    expect([await engine.can('ops', 'delete', post), await engine.can('alice', 'delete', post)]).toEqual([false, false])
  })
})
