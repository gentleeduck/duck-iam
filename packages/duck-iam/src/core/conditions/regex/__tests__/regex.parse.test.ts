import { describe, expect, it } from 'vitest'
import { canBeEmpty, modifiersOf, type Part, parseRegex, partsOf } from '../regex.parse'

// What a pattern costs is judged on these parts, so a spelling read wrong is a slow pattern let through.

const raw = String.raw

/** Whether this runtime's `RegExp` reads a modifier group such as `(?i:x)`. Node 22, which CI runs, refuses one. */
const READS_MODIFIERS = ((): boolean => {
  const group = '(?i:x)'
  try {
    return new RegExp(group).test('X')
  } catch {
    return false
  }
})()

function onlyPart(pattern: string): Part {
  const [[part, ...more] = [], ...branches] = parseRegex(pattern)
  if (part === undefined || more.length + branches.length > 0) return expect.fail(`${pattern} is not one part`)
  return part
}

describe('parseRegex', () => {
  it.each<[Part['kind'], readonly string[]]>([
    ['char', ['a', '.', ' ', ']', '}', raw`\d`, raw`\.`, raw`\\`, raw`\t`, raw`\0`, raw`\012`, raw`\cA`]],
    ['char', [raw`\x61`, raw`\u0061`, raw`\k`, '[]', '[^]', '[a-z]', raw`[a\]+b]`, raw`[\b]`, '[(|)*]', '[\\\n]']],
    ['edge', ['^', '$', raw`\b`, raw`\B`]],
    ['backref', [raw`\1`, raw`\12`]],
  ])('reads one %s', (kind, sources) => {
    for (const source of sources) {
      expect(parseRegex(source)).toEqual([[{ branches: [], kind, max: 1, min: 1, source }]])
    }
  })

  // The engine takes each of these for plain characters, one for every character that is left to read.
  it.each([
    [raw`\x6`, 'x6'],
    [raw`\u006`, 'u006'],
    [raw`\c1`, raw`\c1`],
    ['a{', 'a{'],
    ['a{,3}', 'a{,3}'],
    ['a{1,2', 'a{1,2'],
    ['{a}', '{a}'],
  ])('reads %s as the plain text %s', (pattern, text) => {
    expect(new RegExp(`^${pattern}$`).test(text)).toBe(true)
    const [parts = []] = parseRegex(pattern)
    expect(parts.map(({ kind, min, max }) => [kind, min, max])).toEqual([...text].map(() => ['char', 1, 1]))
  })

  // In a pattern that names no group it is plain text, so `\k<(a+)+>` holds a group and its quantifiers.
  it(raw`reads \k<name> as a backreference only next to a named group`, () => {
    const sources = (pattern: string): string[] => partsOf(parseRegex(pattern)).map(({ source }) => source)
    for (const named of ['(?<a>x)', '(?i:(?<a>x))', '(?=(?<a>x))', raw`\[(?<a>x)`, raw`\c(?<a>x)`]) {
      const pattern = raw`${named}\k<a>`
      // A runtime that cannot build a modifier group has no answer to compare the parser's with.
      if (READS_MODIFIERS || !named.startsWith('(?i:')) {
        expect(new RegExp(pattern).test(raw`[xx\cxx`), pattern).toBe(true)
      }
      expect(partsOf(parseRegex(pattern)).at(-1), pattern).toMatchObject({ kind: 'backref', source: raw`\k<a>` })
    }
    for (const plain of ['', '(x)', '(?<=x)', '(?<!x)', raw`\(?<a>`, '[(?<a>]', raw`[\](?<a>]`, raw`(\x?<a>)`]) {
      const pattern = raw`${plain}\k<(a+)+>`
      expect(new RegExp(pattern).test('xk<aa> <a>k<aa>'), pattern).toBe(true)
      expect(sources(pattern).slice(-5), pattern).toEqual([raw`\k`, '<', 'a', '(a+)', '>'])
    }
  })

  it.each([
    ['', 1, 1],
    ['?', 0, 1],
    ['*', 0, Infinity],
    ['+', 1, Infinity],
    ['{3}', 3, 3],
    ['{0}', 0, 0],
    ['{3,}', 3, Infinity],
    ['{3,12}', 3, 12],
  ])('reads the quantifier "%s", lazy or not', (quantifier, min, max) => {
    for (const source of ['a', raw`\x61`, '[ab]', '(a)', raw`\1`]) {
      for (const lazy of quantifier === '' ? [''] : ['', '?']) {
        const [[part, next] = []] = parseRegex(`${source}${quantifier}${lazy}b`)
        expect(part, source + quantifier + lazy).toMatchObject({ max, min, source })
        expect(next?.source, source + quantifier + lazy).toBe('b')
      }
    }
  })

  it.each([
    ['group', '('],
    ['group', '(?:'],
    ['group', '(?<name>'],
    ['ahead', '(?='],
    ['ahead', '(?!'],
    ['behind', '(?<='],
    ['behind', '(?<!'],
  ])('reads a %s that opens with "%s"', (kind, opening) => {
    const part = onlyPart(`${opening}ab|c|)`)
    expect(part).toMatchObject({ kind, source: `${opening}ab|c|)` })
    expect(part.branches.map((branch) => branch.map(({ source }) => source))).toEqual([['a', 'b'], ['c'], []])
  })

  // Some versions of V8 lose a modifier in some places and apply it in others, so a part does not take one along.
  it('reads a part as written, without the modifiers around it', () => {
    const sources = (pattern: string): string[] => partsOf(parseRegex(pattern)).map(({ source }) => source)
    expect(sources('(?i:a)b')).toEqual(['a', '(?i:a)', 'b'])
    expect(sources('(?-i:a)')).toEqual(['a', '(?-i:a)'])
    expect(sources('(?i:(a(?m-s:b)))c')).toEqual(['a', 'b', '(?m-s:b)', '(a(?m-s:b))', '(?i:(a(?m-s:b)))', 'c'])
  })

  it('reads a pattern that does not compile as far as it goes', () => {
    const sources = (pattern: string): string[][] =>
      parseRegex(pattern).map((branch) => branch.map(({ source }) => source))
    expect(sources('a)b|c')).toEqual([['a', 'b'], ['c']])
    expect(sources('a(b|c')).toEqual([['a', '(b|c']])
    expect(sources('[a+')).toEqual([['[', 'a']])
    expect(sources('*a')).toEqual([['*', 'a']])
    expect(sources('a\\')).toEqual([['a', '\\']])
  })
})

describe('modifiersOf', () => {
  it('holds every flag that a modifier of the pattern names, turned on or off', () => {
    const flags = (pattern: string): string[] => [...modifiersOf(parseRegex(pattern))].sort()
    expect(flags('a(b)(?:c)(?=d)(?<e>f)')).toEqual([])
    expect(flags('(?i:a)')).toEqual(['i'])
    expect(flags('a|(?=(?-m:(?s:b)))')).toEqual(['m', 's'])
    // In a class or after a backslash it is plain text.
    expect(flags(String.raw`[(?i:]\(?m:`)).toEqual([])
  })
})

describe('partsOf', () => {
  it('lists what a group holds before the group', () => {
    const parts = partsOf(parseRegex('a(b(c)|d)(?=e)'))
    expect(parts.map(({ source }) => source)).toEqual(['a', 'b', 'c', '(c)', 'd', '(b(c)|d)', 'e', '(?=e)'])
  })
})

describe('canBeEmpty', () => {
  it('holds for every part that can be passed without reading', () => {
    for (const pattern of [
      'a?',
      'a*',
      'a{0,3}',
      '(a?)',
      '(a|)',
      '(a*b?)+',
      '^',
      raw`\b`,
      '(?=a)',
      '(?<!a)',
      raw`\1`,
      '(^$)',
    ]) {
      expect(canBeEmpty(onlyPart(pattern)), pattern).toBe(true)
    }
    for (const pattern of ['a', 'a+', 'a{2,}', '[]', '(a)', '(a?b)', '(a|b)+', '(^a)']) {
      expect(canBeEmpty(onlyPart(pattern)), pattern).toBe(false)
    }
  })
})
