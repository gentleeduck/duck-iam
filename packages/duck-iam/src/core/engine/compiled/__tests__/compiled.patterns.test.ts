import { describe, expect, it } from 'vitest'
import { type IamError, metaOf } from '../../../errors'
import { matchesAction, matchesResource } from '../../../resolve'
import { PatternMap } from '../compiled.patterns'

/** Every string of up to `length` characters, over a letter, the ones a pattern gives a meaning, and `/`, which has none. */
function strings(length: number): string[] {
  let level = ['']
  const all = ['']
  for (let i = 0; i < length; i++) {
    level = level.flatMap((s) => ['a', ':', '.', '/', '*'].map((c) => s + c))
    all.push(...level)
  }
  return all
}

/** What a check finds: the contents of every place that holds something for `value`. */
function found<T>(map: PatternMap<T>, value: string): T[] {
  const all: T[] = []
  const places = map.places(value)
  for (let place = 0; place < places; place++) {
    const held = map.at(place, value)
    if (held !== undefined) all.push(held)
  }
  return all
}

describe('PatternMap finds what trying every pattern would', () => {
  // One character longer than the values, so a whole value with `*` after it is among the patterns.
  const patterns = strings(5)
  const values = strings(4)

  it.each([
    ['actions', ':', matchesAction],
    ['resources', ':.', matchesResource],
  ] as const)('%s: each matching pattern once, and no other', (_, separators, matches) => {
    const map = new PatternMap<string>(separators)
    for (const pattern of patterns) map.getOrAdd(pattern, () => pattern)

    for (const value of values) {
      const tried = patterns.filter((pattern) => matches(pattern, value))
      expect(found(map, value).sort(), `value ${JSON.stringify(value)}`).toEqual(tried.sort())
    }
  })
})

describe('PatternMap', () => {
  it.each(['*', 'org.*', 'org'])('makes one entry for `%s`, however often it is added', (pattern) => {
    const map = new PatternMap<string[]>(':.')
    map.getOrAdd(pattern, () => []).push('first')
    map.getOrAdd(pattern, () => []).push('second')
    expect(found(map, pattern === 'org.*' ? 'org.team' : 'org')).toEqual([['first', 'second']])
  })

  // SECURITY: the action and resource come from the request, so a long one must not mean more work.
  it('looks in as many places as the patterns need, whatever the value', () => {
    const map = new PatternMap<string>(':.')
    expect(map.places('org.team')).toBe(0)
    for (const pattern of ['*', 'org.*', 'abc.*', 'org.team.*', 'post']) map.getOrAdd(pattern, () => pattern)
    // `*`, the value itself, and the two lengths the three prefixes have.
    expect(map.places('org.team')).toBe(4)
    expect(map.places(`org.${'a.'.repeat(1_000)}`)).toBe(4)
  })

  it('refuses a value that is not a string only when a prefix must be compared with it', () => {
    const map = new PatternMap<string>(':.')
    map.getOrAdd('*', () => 'all')
    const missing = undefined as unknown as string
    expect(found(map, missing)).toEqual(['all'])
    map.getOrAdd('org.*', () => 'org')
    try {
      map.places(missing)
      expect.unreachable()
    } catch (err) {
      expect(metaOf(err as IamError<'IAM_VALIDATION_FAILED'>, 'IAM_VALIDATION_FAILED')).toEqual({
        issues: ['the action or the resource type is not a string'],
        kind: 'request',
      })
    }
  })
})
