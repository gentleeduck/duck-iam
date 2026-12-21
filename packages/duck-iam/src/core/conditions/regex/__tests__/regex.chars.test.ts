import { describe, expect, it } from 'vitest'
import { mulberry32 } from '../../../../test/mulberry32'
import { ANY_CHAR, charReader } from '../regex.chars'
import { type Part, parseRegex, partsOf } from '../regex.parse'

// Whether two parts can read the same character is settled on a few samples. These tests ask about every character.

const raw = String.raw
const EVERY_CHAR = Array.from({ length: 0x1_0000 }, (_, code) => String.fromCharCode(code)).join('')

/** The two parts of a pattern, and whether the reader says that they share a character. */
function readTwo(pattern: string): { parts: readonly Part[]; shared: boolean } {
  const charsOf = charReader(pattern)
  const [parts = []] = parseRegex(pattern)
  expect(parts, pattern).toHaveLength(2)
  const [one, other] = parts.map(charsOf)
  return { parts, shared: ((one ?? 0n) & (other ?? 0n)) !== 0n }
}

describe('charReader', () => {
  it('has a sample of every stretch of characters that a class or an escape can tell apart', () => {
    const classes = ['.', raw`\d`, raw`\w`, raw`\s`, raw`\t`, raw`\n`, raw`\v`, raw`\f`, raw`\r`, raw`[\b]`]
    const rules = classes.map((source) => new RegExp(source))
    const kindOf = (char: string | undefined): string | undefined =>
      char && rules.map((rule) => Number(rule.test(char))).join('')
    const code = (at: number): string => raw`\u${at.toString(16).padStart(4, '0')}`
    const charsOf = charReader('')

    let start = 0
    let stretches = 0
    for (let end = 1; end <= EVERY_CHAR.length; end++) {
      if (kindOf(EVERY_CHAR[end]) === kindOf(EVERY_CHAR[start])) continue
      const stretch = `[${code(start)}-${code(end - 1)}]`
      const [part] = partsOf(parseRegex(stretch))
      expect(part && charsOf(part), stretch).not.toBe(0n)
      start = end
      stretches++
    }
    expect(stretches).toBeGreaterThan(20)
  })

  it('knows for any two parts of one character whether they share one', () => {
    const rng = mulberry32(0xc4a5)
    const int = (n: number): number => Math.floor(rng() * n)
    const pick = <T>(list: readonly T[]): T => list[int(list.length)] as T
    const hex = (code: number, digits: number): string => code.toString(16).padStart(digits, '0')
    // Every kind of character next to the ones at which a class such as `\s` starts or stops.
    const codeNear = (): number =>
      pick([0, 9, 13, 32, 48, 57, 65, 90, 95, 97, 122, 160, 5760, 8192, 8232, 65279, 65533]) + int(3)
    const single = (): string => {
      const code = rng() < 0.7 ? codeNear() : int(0x1_0000)
      return pick([
        () => raw`\u${hex(code, 4)}`,
        () => raw`\x${hex(code % 256, 2)}`,
        () => raw`\c${String.fromCharCode(65 + (code % 26))}`,
        () => raw`\0`,
        () => pick([...'abzAZ09_- ,:;/@#%&=!~<>\u00e9\u4e00']),
        () => pick([raw`\t`, raw`\n`, raw`\v`, raw`\f`, raw`\r`, raw`\.`, raw`\-`, raw`\/`, raw`\]`, raw`\\`]),
      ])()
    }
    const set = (): string => pick([raw`\d`, raw`\D`, raw`\w`, raw`\W`, raw`\s`, raw`\S`])
    const octal = (): string => `\\${int(256).toString(8)}`
    const control = (): string => raw`\c${pick([...'0123456789_'])}`
    const inClass = (): string =>
      pick([set, octal, control, single, single, () => `${single()}-${single()}`, () => `${single()}-${single()}`])()
    const part = (): string => {
      const roll = rng()
      if (roll < 0.2) return single()
      if (roll < 0.35) return rng() < 0.2 ? '.' : set()
      return `[${rng() < 0.3 ? '^' : ''}${Array.from({ length: int(4) }, inClass).join('')}]`
    }

    const found = { apart: 0, shared: 0 }
    while (found.apart + found.shared < 1_500) {
      const [one, other] = [part(), part()]
      let both: RegExp
      try {
        both = new RegExp(`(?=${one})${other}`)
      } catch {
        continue // a range such as `[z-a]`
      }
      // The `{1}` keeps `\0` and `1` from being read as `\01`.
      const { shared } = readTwo(`${one}{1}${other}{1}`)
      const truth = both.test(EVERY_CHAR)
      expect(shared, `${one} and ${other}`).toBe(truth)
      found[truth ? 'shared' : 'apart']++
    }
    // Control: both answers came up often.
    expect(Math.min(found.apart, found.shared)).toBeGreaterThan(200)
  }, 60_000)

  it('knows which single characters a group can read as a whole', () => {
    const rng = mulberry32(0x96095)
    const int = (n: number): number => Math.floor(rng() * n)
    const pick = <T>(list: readonly T[]): T => list[int(list.length)] as T
    const branch = (depth: number): string => Array.from({ length: int(4) }, () => part(depth)).join('')
    const part = (depth: number): string =>
      (depth > 0 && rng() < 0.4 ? group(depth - 1) : pick(['a', 'b', '[ab]', '[^a]', raw`\w`, '.', '[]'])) +
      pick(['', '', '', '?', '*', '+', '{2}', '{2,}', '{0,2}', '{1,3}'])
    const group = (depth: number): string =>
      `(${pick(['', '?:'])}${Array.from({ length: 1 + int(3) }, () => branch(depth)).join('|')})`

    const found = { apart: 0, shared: 0 }
    for (let round = 0; round < 1_000; round++) {
      const pattern = group(2)
      const whole = new RegExp(`^${pattern}$`)
      for (const letter of ['a', 'b', '-', raw`\n`]) {
        const truth = whole.test(JSON.parse(`"${letter}"`))
        expect(readTwo(`${pattern}${letter}`).shared, `${pattern} and ${letter}`).toBe(truth)
        found[truth ? 'shared' : 'apart']++
      }
    }
    expect(Math.min(found.apart, found.shared)).toBeGreaterThan(1_000)
  }, 60_000)

  it.each([
    ['what follows a range', raw`[^\W\dA-Z_a-m]`, raw`\w`],
    ['the other case of a letter', '(?i:k)', raw`[^\Wa-z\d_]`],
    ['what a group reads next to an edge', raw`(^a\b$)`, 'a'],
    ['what a group reads next to a lookaround', '((?=.)a(?<=.))', 'a'],
    ['what a group reads next to an empty backreference', raw`(\1a)`, 'a'],
  ])('knows %s', (_, one, other) => {
    expect(readTwo(one + other).shared).toBe(true)
  })

  // Node 24 and 25 lose the `i` of `(?i:` in some places, and read some parts after one without the case.
  it('reads every part both with and without the flags that a modifier of the pattern names', () => {
    const shared = (pattern: string, one: number, other: number): boolean => {
      const charsOf = charReader(pattern)
      const parts = partsOf(parseRegex(pattern))
      const [a, b] = [parts[one], parts[other]]
      if (a === undefined || b === undefined) return expect.fail(`${pattern} has no part ${one} or ${other}`)
      return (charsOf(a) & charsOf(b)) !== 0n
    }
    expect(shared('A(?i:[^a])', 0, 1)).toBe(true)
    expect(shared('a(?i:)A', 0, 2)).toBe(true)
    expect(shared('aA', 0, 1)).toBe(false)
    expect(shared('.(?s:)\n', 0, 2)).toBe(true)
    expect(shared('.\n', 0, 1)).toBe(false)
  })

  // V8 tests a class of more than 16 ranges outside the compiled pattern, which is up to ten times slower.
  it('knows how many ranges of characters a class holds, with either reading of a modifier', () => {
    const rng = mulberry32(0x7a49e)
    const int = (n: number): number => Math.floor(rng() * n)
    const pick = <T>(list: readonly T[]): T => list[int(list.length)] as T
    const hex = (code: number): string => raw`\u${code.toString(16).padStart(4, '0')}`
    const code = (): number => (rng() < 0.5 ? int(0x1_0000) : pick([0, 9, 32, 48, 65, 97, 160]) + int(40))
    const single = (): string => (rng() < 0.4 ? pick([...'abzAZ09_ ,:;/@#%&=!~<>']) : hex(code()))
    const range = (): string => {
      const from = code()
      return `${hex(from)}-${hex(Math.min(from + int(30), 0xffff))}`
    }
    // `\D`, `\W` and `\S` read almost everything, so they are rare here.
    const set = (): string => pick([raw`\d`, raw`\w`, raw`\s`, raw`\s`, raw`\D`, raw`\W`, raw`\S`])
    const item = (): string => pick([set, single, single, single, range, range])()
    let large = 0
    for (let round = 0; round < 300; round++) {
      const items = `[${rng() < 0.4 ? '^' : ''}${Array.from({ length: 1 + int(20) }, item).join('')}]`
      const source = rng() < 0.3 ? `(?i:${items})` : items
      let part: RegExp
      try {
        part = new RegExp(`^(?:${source})$`)
      } catch {
        continue // a range such as `[z-a]`
      }
      let ranges = 0
      for (let code = 0, inside = false; code <= 0xffff; code++) {
        const reads = part.test(String.fromCharCode(code))
        if (reads && !inside) ranges++
        inside = reads
      }
      const [read] = partsOf(parseRegex(source)).filter(({ kind }) => kind === 'char')
      if (read === undefined) return expect.fail(`${source} holds no class`)
      const counted = charReader(source).rangesOf(read)
      // The reading without the modifier can have more.
      if (source.startsWith('(?i:')) expect(counted, source).toBeGreaterThanOrEqual(ranges)
      else expect(counted, source).toBe(ranges)
      if (ranges > 16) large++
    }
    // Control: some classes were large.
    expect(large).toBeGreaterThan(10)
  }, 60_000)

  it('takes a part that it cannot judge for one that reads everything', () => {
    const readsAll = (pattern: string): boolean => {
      const part = parseRegex(pattern)[0]?.[0]
      return part !== undefined && charReader(pattern)(part) === ANY_CHAR
    }
    expect(readsAll('[z-a]')).toBe(true) // does not compile
    expect(readsAll(raw`\1`)).toBe(true) // reads whatever its group has read
    expect(charReader('[z-a]').rangesOf({ branches: [], kind: 'char', max: 1, min: 1, source: '[z-a]' })).toBe(Infinity)
    // Case is ignored here, and the samples do not hold the other case of these letters.
    for (const letter of ['\u00b5', raw`\xb5`, raw`\u00b5`]) {
      for (const pattern of [`(?i:${letter})`, `(?m:(?si:${letter}))`]) {
        const [part] = partsOf(parseRegex(pattern))
        expect(part && charReader(pattern)(part), pattern).toBe(ANY_CHAR)
      }
    }
  })
})
