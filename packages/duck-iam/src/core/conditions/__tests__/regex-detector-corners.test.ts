import { describe, expect, it } from 'vitest'
import { detectCatastrophicRegex, getCachedRegex } from '../conditions.libs'

// The spellings a screen is easiest to get wrong: one quantifier written another way, or an atom that cannot be read
// on its own. Each refused pattern has a close neighbour that has to stay allowed.

const SAFE = { safe: true }
const refused = (pattern: string) => {
  const result = detectCatastrophicRegex(pattern)
  expect(result.safe, pattern).toBe(false)
  return result.reason
}

describe('the pattern screen reads every spelling of a quantifier', () => {
  it('a `{n,}` with a large lower bound, as it does a large upper one', () => {
    expect(refused('a{1001,}')).toBe('bounded-large-quantifier')
    expect(refused('a{2,1001}')).toBe('bounded-large-quantifier')
    expect(detectCatastrophicRegex('a{1000,}')).toEqual(SAFE)
    expect(detectCatastrophicRegex('a{1001}')).toEqual(SAFE)
  })

  it('a `{n,}` on a group, as it does `+`', () => {
    expect(refused('(a+){2,}')).toContain('nested quantifier')
    expect(refused('(a|ab){2,}')).toContain('alternation inside a quantified group')
    expect(detectCatastrophicRegex('(ab){2,}')).toEqual(SAFE)
  })

  it('a lazy quantifier, which still backtracks', () => {
    expect(refused('a+?a+?')).toContain('adjacent unbounded quantifiers')
    expect(detectCatastrophicRegex('a+?b+?')).toEqual(SAFE)
  })

  it('a `{0,n}` as optional, so it separates nothing', () => {
    expect(refused('a+b{0,1}a+b{0,1}a+')).toContain('competing for the same characters')
    expect(detectCatastrophicRegex('a+b{1,2}a+b{1,2}a+')).toEqual(SAFE)
  })

  it('a group with groups inside as one atom', () => {
    expect(refused('((ab)c)+((ab)c)+')).toContain('adjacent unbounded quantifiers')
    expect(detectCatastrophicRegex('((ab)c)+((de)f)')).toEqual(SAFE)
  })
})

describe('the pattern screen on a pattern that does not compile', () => {
  // `[b-a]` is no class, so nothing can say what it matches.
  it('counts an atom it cannot read as one that overlaps', () => {
    expect(refused('[b-a]+[d-c]+')).toContain('adjacent unbounded quantifiers')
    expect(refused('a+[b-a]a+[b-a]a+')).toContain('competing for the same characters')
    expect(detectCatastrophicRegex('[a-b]+[c-d]+')).toEqual(SAFE)
  })

  it('is never handed back as a pattern, even when nothing in it looks slow', () => {
    for (const pattern of ['(?=a', '[a', 'a)', '(']) expect(getCachedRegex(pattern, new Map()), pattern).toBeNull()
  })

  it('refuses a pattern that is not text', () => {
    for (const pattern of [7, null, undefined, ['a'], /a/] as unknown as string[]) {
      expect(detectCatastrophicRegex(pattern)).toEqual({ reason: 'pattern must be a string', safe: false })
    }
  })

  it('reads a brace that opens no quantifier as a character', () => {
    expect(detectCatastrophicRegex('^a{2$')).toEqual(SAFE)
    expect(getCachedRegex('^a{2$', new Map())?.test('a{2')).toBe(true)
  })
})
