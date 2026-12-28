import { describe, expect, it } from 'vitest'
import { detectCatastrophicRegex, getCachedRegex, MAX_REGEX_LENGTH } from '../conditions.libs'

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

  it('a backreference that repeats, however it is written', () => {
    for (const pattern of ['(a)\\1?', '(a)\\1*', '(a)\\1{2}', '(a)\\1{0,1}', '(a)\\1{1,}', '(?<n>a)\\k<n>+']) {
      expect(refused(pattern), pattern).toBe('backref-quantifier')
    }
    expect(detectCatastrophicRegex('^(a)\\1$')).toEqual(SAFE)
    expect(detectCatastrophicRegex('(a)\\\\1+')).toEqual(SAFE) // a backslash and the digit 1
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

// The screen walks the pattern once per rule. A walk that ends at the first part it steps over misses what follows.
describe('the pattern screen reads the whole pattern', () => {
  /** One slow shape for each rule, with the reason that rule gives. */
  const SLOW: readonly (readonly [pattern: string, reason: string])[] = [
    ['(\\w+)\\1+', 'backref-quantifier'],
    ['(?=(b+)+)', 'lookaround-with-quantified-group'],
    ['(?<!\\.(b+)+)', 'lookaround-with-quantified-group'],
    ['b{1,5000}', 'bounded-large-quantifier'],
    ['(b+)+', 'nested quantifier'],
    ['(b|bb)+', 'alternation inside a quantified group'],
    ['b+c+d+e+f+', 'unbounded quantifiers exceed limit of 4'],
    ['b+b+', 'adjacent unbounded quantifiers'],
    ['b+-?b+-?b+', 'competing for the same characters'],
    ['(?:\\b)+', 'reads no character'],
  ]
  /** One of each part a walk steps over. The quantifiers inside the class are plain characters. */
  const FINE: readonly string[] = [
    'a',
    '\\.',
    '\\\\',
    '[xy]',
    '[\\]+*+*+]',
    '[]',
    'a?',
    'a{2}',
    'a{2,}',
    'a{1,3}',
    'a{',
    '(a)',
    '(a\\))',
    '((a)a)',
    '(?=a)',
    '(?<!a\\))',
  ]

  it('allows every harmless part, alone and next to each other one', () => {
    for (const first of FINE) {
      expect(detectCatastrophicRegex(first), first).toEqual(SAFE)
      for (const second of FINE) {
        if (first !== second) expect(detectCatastrophicRegex(first + second), first + second).toEqual(SAFE)
      }
    }
  })

  it.each(SLOW)('refuses %s behind and in front of any of them, for the same reason', (slow, reason) => {
    expect(refused(slow)).toContain(reason)
    for (const fine of FINE) {
      expect(refused(fine + slow), fine + slow).toContain(reason)
      expect(refused(slow + fine), slow + fine).toContain(reason)
    }
  })

  // Such a loop means the same written once. Bun 1.4 runs every step of a pattern that holds one about six times slower
  // than Node does, so a pattern the step count let through took 1.1 seconds there.
  it('refuses a part that repeats more than once and reads no character', () => {
    for (const loop of ['()+', '()*', '(?:)*', '(?:\\B)+', '(?:(?=a))+', '(?:(?<=a)){3}', '(?=a)+', '((?=a)|\\b){2}']) {
      expect(refused(`a${loop}b`), loop).toContain('reads no character')
    }
    for (const fine of ['(?:\\b)?', '(?:\\b){1}', '(?=a)', '(?:\\ba)+', '(?:a){2}', '(?:(?=a)a)*']) {
      expect(detectCatastrophicRegex(`a${fine}b`), fine).toEqual(SAFE)
    }
  })

  it('reads a group however deep it is', () => {
    expect(refused('(?=((b)+))')).toBe('lookaround-with-quantified-group')
    expect(refused('((b|c)d)+')).toContain('alternation inside a quantified group')
    expect(refused('(b)+(c)+((d)+(e)+)(f)+')).toContain('5 unbounded quantifiers')
  })

  it('allows a pattern of exactly the longest length', () => {
    expect(detectCatastrophicRegex('a'.repeat(MAX_REGEX_LENGTH))).toEqual(SAFE)
    expect(refused('a'.repeat(MAX_REGEX_LENGTH + 1))).toContain('exceeds MAX_REGEX_LENGTH (128)')
  })

  it('ends a class at its first bracket, even an empty class', () => {
    expect(refused('[]a+b+c+d+e+[x]')).toContain('5 unbounded quantifiers')
  })

  // Overlap is tried on sample characters, so each sample has to count on its own.
  it.each([
    ...[...' _-./@:%\t'].map((char) => [`[${char}"]`, `[${char}']`]),
    // `a`, `Z` and `0`, none of them written out: a pattern's own letters and digits are samples too.
    ['[^\\W\\dA-Zb-z_]', '\\w'],
    ['[^\\W\\dA-Ya-z_]', '\\w'],
    ['[^\\W1-9A-Za-z_]', '\\w'],
  ])('finds the one character that %j and %j share', (one, other) => {
    expect(refused(`${one}+${other}+`)).toContain('adjacent unbounded quantifiers')
    expect(refused(`${one}+${other}${one}+${other}${one}+`)).toContain('competing for the same characters')
    expect(detectCatastrophicRegex(`${one}+[']${one}+[']${one}+`)).toEqual(SAFE)
  })
})

// Three quantifiers over the same characters are slow only when nothing between them can tell them apart.
describe('the pattern screen weighs everything between two quantifiers', () => {
  it('one part that separates is enough, wherever it stands', () => {
    expect(refused('a+-?_?a+-?_?a+')).toContain('competing for the same characters')
    for (const between of ['x-?', '-?x', '-?x_?']) {
      expect(detectCatastrophicRegex(`a+${between}a+${between}a+`), between).toEqual(SAFE)
    }
  })

  it('a part separates unless both neighbours can match it', () => {
    expect(refused('[ac]+c[bc]+c[ac]+')).toContain('competing for the same characters')
    expect(detectCatastrophicRegex('[ac]+a[bc]+b[ac]+')).toEqual(SAFE) // only the one before it, both times
    expect(detectCatastrophicRegex('[ac]+b[bc]+a[ac]+')).toEqual(SAFE) // only the one after it
  })

  it('names all three', () => {
    expect(refused('\\w+-?[a-z]+-?a+')).toContain('(`\\w` then `[a-z]` then `a`)')
  })

  it('names two next to each other first', () => {
    expect(refused('a+a+-?a+')).toContain('adjacent unbounded quantifiers')
  })

  it('an anchor separates nothing', () => {
    expect(refused('^a+\\b-?a+\\b-?a+')).toContain('competing for the same characters')
    expect(detectCatastrophicRegex('^a+\\b-?a+\\b')).toEqual(SAFE)
  })

  it('quantifiers in different branches do not compete', () => {
    expect(detectCatastrophicRegex('^a+|a+$')).toEqual(SAFE)
    expect(detectCatastrophicRegex('^a+-?a+|-?a+$')).toEqual(SAFE)
  })
})

describe('the pattern screen on a pattern that does not compile', () => {
  // `[b-a]` is no class, so nothing can say what it matches.
  it('counts an atom it cannot read as one that overlaps', () => {
    expect(refused('[b-a]+[d-c]+')).toContain('adjacent unbounded quantifiers')
    expect(refused('a+[b-a]a+[b-a]a+')).toContain('competing for the same characters')
    expect(refused('[b-a]+x[d-c]+x[f-e]+')).toContain('competing for the same characters')
    expect(detectCatastrophicRegex('[a-b]+[c-d]+')).toEqual(SAFE)
  })

  it('goes on past a bracket that has no partner', () => {
    expect(refused('(?=a(?=(b+)+)')).toBe('lookaround-with-quantified-group')
    expect(refused('a)(b+)+')).toContain('nested quantifier')
    expect(refused('[a+b+c+d+e+')).toContain('5 unbounded quantifiers')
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

  // V8 runs a pattern in its interpreter until it has run once, on a value of under 1,000 characters. This one took
  // eight times as long there as compiled, on Node 22 to 26. Both run here, so a slow machine slows both.
  it('is handed back after one run, so a check runs it compiled', () => {
    const pattern = `a{1,69}(?:${'()'.repeat(40)}a){1,69}(?!)`
    const time = (re: RegExp | null): number => {
      const started = performance.now()
      expect(re?.test('a'.repeat(300))).toBe(false)
      return performance.now() - started
    }
    // Another source, so that V8 shares nothing with the first. `|z` reads none of the `a`s.
    const interpreted = time(new RegExp(`${pattern}|z`))
    expect(time(getCachedRegex(pattern, new Map()))).toBeLessThan(interpreted / 3)
  })
})

// SECURITY: `(?i:` folds letters past ASCII by each runtime's own Unicode tables. Bun 1.4 lacks five pairs added in
// Unicode 16, so a deny on `(?i:[\u0180-\u024f])` skipped `\ua7dc` there and fired on Node. Deno, Workers and Bun lack
// the pairs of Unicode 17 that Node 25 has. A pattern must decide the same on every runtime.
describe('the pattern screen refuses a case-insensitive group that holds letters past ASCII', () => {
  it.each([
    String.raw`(?i:[\u0180-\u024f])`,
    String.raw`^(?i:\u019b)$`,
    String.raw`^(?i:[\u0264\u019b\u1c8a\ua7cd\ua7db])$`,
    '^(?i:ƛ)$',
  ])('%s', (pattern) => {
    expect(refused(pattern)).toMatch(/^a modifier group that names `i`/)
  })

  it('CONTROL: both cases written out are accepted', () => {
    expect(detectCatastrophicRegex(String.raw`^[\u019b\ua7dc]$`)).toEqual(SAFE)
    expect(detectCatastrophicRegex(String.raw`[\u0180-\u024f\ua7cb\ua7dc]`)).toEqual(SAFE)
  })
})
