import { describe, expect, it } from 'vitest'
import { mulberry32 } from '../../../../test/mulberry32'
import { charReader } from '../regex.chars'
import { type Part, parseRegex } from '../regex.parse'
import { countSteps, EMPTY_ROUND_STEPS, GROUP_STEPS, ROUND_STEPS, stepWeight } from '../regex.steps'

// The step count is a promise about every value, so it is held against a matcher that really takes the steps. That one
// follows the language specification and has to agree with `RegExp`, so a mistake in it cannot hide one in the count.

/** A part of a random pattern. The matcher walks this tree and never sees what the parser made of the pattern. */
interface Node {
  readonly kind: Part['kind']
  /** The text of a part that holds no others. */
  readonly text: string
  readonly quantifier: string
  readonly min: number
  readonly max: number
  readonly branches: Tree
  readonly negated: boolean
  /** The number of a group that captures, or of the group a backreference repeats. 0 for any other part. */
  readonly group: number
  /** The numbers of all groups in here that capture. A new round forgets what they have read. */
  readonly captures: readonly number[]
}
type Tree = readonly (readonly Node[])[]

/** A part that holds nothing and is there once. */
const PLAIN = { branches: [], captures: [], group: 0, max: 1, min: 1, negated: false, quantifier: '', text: '' }
const START: Node = { ...PLAIN, kind: 'edge', text: '^' }
/** No value holds an `x`, so a pattern that ends with one has to try every way there is. */
const END: Node = { ...PLAIN, kind: 'char', text: 'x' }

const CHARS = ['a', 'b', '-', '[ab]', '[^a]', String.raw`\w`, '.', String.raw`\x61`, String.raw`[\W_]`, '[]', '[^]']
const EDGES = ['^', '$', String.raw`\b`, String.raw`\B`]
const LETTERS = ['a', 'b', '-', '\n']
const QUANTIFIERS: readonly (readonly [text: string, min: number, max: number])[] = [
  ['', 1, 1],
  ['', 1, 1],
  ['', 1, 1],
  ['?', 0, 1],
  ['*', 0, Infinity],
  ['+', 1, Infinity],
  ['??', 0, 1],
  ['*?', 0, Infinity],
  ['{2}', 2, 2],
  ['{0,2}', 0, 2],
  ['{1,3}', 1, 3],
  ['{2,}', 2, Infinity],
  ['{0}', 0, 0],
]

/** Every value of `a` and `b` with up to four characters. */
const SHORT_VALUES = ['']
for (const value of SHORT_VALUES) if (value.length < 4) SHORT_VALUES.push(`${value}a`, `${value}b`)

/** Length of the values that are searched for, and the steps after which the matcher gives up. */
const LENGTH = 10
const MOST_STEPS = 5_000

/** Every pattern like `^(a*|a?)x` and `^a(a{2}a*)+x`, with up to two parts in the brackets. */
function smallTrees(): Tree[] {
  const quantifiers = QUANTIFIERS.filter(([text]) => ['', '?', '*', '+', '{2}', '{0,2}', '{2,}'].includes(text)).slice(
    2,
  )
  const repeated = (body: Partial<Node>): Node[] =>
    quantifiers.map(([quantifier, min, max]) => ({ ...PLAIN, kind: 'group', ...body, max, min, quantifier }))
  const a: Node = { ...PLAIN, kind: 'char', text: 'a' }
  const twoWays: Node = { ...PLAIN, branches: [[], []], kind: 'group' }
  const chars = repeated({ kind: 'char', text: 'a' })
  const bodies: Tree[] = [
    [[twoWays]],
    [[a, twoWays]],
    [[twoWays, a]],
    ...chars.flatMap((one) => [[[one]], [[one], []], ...chars.flatMap((two) => [[[one, two]], [[one], [two]]])]),
  ]
  const groups = bodies.flatMap((branches) => repeated({ branches }))
  return groups.flatMap((group) => [[[START, group, END]], [[START, a, group, END]]])
}

function randomTree(rng: () => number): Tree {
  const int = (n: number): number => Math.floor(rng() * n)
  const pick = <T>(list: readonly T[]): T => list[int(list.length)] as T
  let groups = 0

  const branchesOf = (depth: number): Node[][] => {
    const branches = Array.from({ length: 1 + int(2) }, () => Array.from({ length: 1 + int(3) }, () => node(depth)))
    return rng() < 0.2 ? [...branches, []] : branches
  }
  const node = (depth: number): Node => {
    const roll = rng()
    if (roll < 0.04) return { ...PLAIN, kind: 'edge', text: pick(EDGES) }
    if (roll < 0.12 && groups > 0) return { ...PLAIN, group: 1 + int(groups), kind: 'backref' }
    if (roll < 0.17 && depth > 0) {
      const kind = pick(['ahead', 'behind'] as const)
      return { ...PLAIN, branches: branchesOf(depth - 1), kind, negated: rng() < 0.5 }
    }
    const [quantifier, min, max] = pick(QUANTIFIERS)
    if (roll < 0.4 && depth > 0) {
      const before = groups
      const group = rng() < 0.5 ? ++groups : 0
      const branches = branchesOf(depth - 1)
      const captures = Array.from({ length: groups - before }, (_, i) => before + 1 + i)
      return { ...PLAIN, branches, captures, group, kind: 'group', max, min, quantifier }
    }
    return { ...PLAIN, kind: 'char', max, min, quantifier, text: pick(CHARS) }
  }

  return branchesOf(2).map((parts) => [...(rng() < 0.6 ? [START] : []), ...parts, ...(rng() < 0.7 ? [END] : [])])
}

function write(tree: Tree): string {
  const writeNode = (node: Node): string => {
    if (node.kind === 'backref') return `\\${node.group}`
    if (node.kind === 'group') return `(${node.group > 0 ? '' : '?:'}${write(node.branches)})${node.quantifier}`
    if (node.kind === 'char' || node.kind === 'edge') return node.text + node.quantifier
    return `(?${node.kind === 'behind' ? '<' : ''}${node.negated ? '!' : '='}${write(node.branches)})`
  }
  return tree.map((parts) => parts.map(writeNode).join('')).join('|')
}

/** What the parser should read from a pattern, without the sources. */
type Shape = readonly (readonly [kind: string, min: number, max: number, held: readonly Shape[]])[]
function shapeOf(branches: readonly (readonly (Node | Part)[])[]): Shape[] {
  return branches.map((parts) => parts.map(({ kind, min, max, branches: held }) => [kind, min, max, shapeOf(held)]))
}

/** Which of the letters each part reads, asked of the engine once. */
const READS = new Map(CHARS.map((text) => [text, LETTERS.filter((letter) => new RegExp(`^${text}$`).test(letter))]))

/** Whether every way in begins with `^`. An engine sees that, and tries no place but the first. */
function startsWithCaret(tree: Tree): boolean {
  return tree.every(([first]) => {
    return first?.text === '^' || (first?.kind === 'group' && !first.quantifier && startsWithCaret(first.branches))
  })
}

/** Where each group stood when it last read something. */
type Spans = readonly (readonly [from: number, to: number] | undefined)[]
type Next = (at: number, spans: Spans) => boolean
type Matcher = (at: number, spans: Spans, next: Next) => boolean

class GaveUp extends Error {}

/**
 * Compiles a pattern the way ECMA-262 does ("CompileSubpattern"), into a function that counts every character and edge
 * it tries, and every group and round it ends. `matched` is null when that took too many steps.
 */
function compile(tree: Tree): (value: string) => { matched: boolean | null; steps: number } {
  let text = ''
  let steps = 0
  let groups = 0
  const step = (count = 1): void => {
    steps += count
    if (steps > MOST_STEPS) throw new GaveUp()
  }

  /** Counts `cost` whenever `match` has come to its end. */
  const charge = (match: Matcher, cost: number): Matcher => {
    return (at, spans, next) =>
      match(at, spans, (to, now) => {
        step(cost)
        return next(to, now)
      })
  }

  const compileBranches = (branches: Tree, back: boolean): Matcher => {
    const all = branches.map((parts) =>
      (back ? [...parts].reverse() : parts)
        .map((part) => compileRounds(part, back))
        .reduceRight<Matcher>(
          (rest, first) => (at, spans, next) => first(at, spans, (to, now) => rest(to, now, next)),
          (at, spans, next) => next(at, spans),
        ),
    )
    return (at, spans, next) => all.some((branch) => branch(at, spans, next))
  }

  const compileRounds = (node: Node, back: boolean): Matcher => {
    if (node.quantifier === '') return compileOnce(node, back)
    // `a+`, `a*` and `a?` need no count.
    const counted = node.max > 1 && (node.kind === 'group' || node.quantifier.startsWith('{'))
    const once = charge(compileOnce(node, back), counted ? ROUND_STEPS : 0)
    const lazy = /.\?$/.test(node.quantifier)
    const rounds = (min: number, max: number, at: number, spans: Spans, next: Next): boolean => {
      if (max === 0) return next(at, spans)
      const again = (): boolean => {
        const fresh =
          node.captures.length === 0 ? spans : spans.map((span, i) => (node.captures.includes(i) ? undefined : span))
        // A round that does not have to be there must read something.
        return once(
          at,
          fresh,
          (to, now) => (min > 0 || to !== at) && rounds(Math.max(min - 1, 0), max - 1, to, now, next),
        )
      }
      if (min > 0) return again()
      return lazy ? next(at, spans) || again() : again() || next(at, spans)
    }
    return (at, spans, next) => rounds(node.min, node.max, at, spans, next)
  }

  const compileOnce = (node: Node, back: boolean): Matcher => {
    if (node.kind === 'group') {
      const body = charge(compileBranches(node.branches, back), GROUP_STEPS)
      groups = Math.max(groups, node.group)
      if (node.group === 0) return body
      return (at, spans, next) =>
        body(at, spans, (to, now) =>
          next(
            to,
            now.map((span, i) => (i === node.group ? (back ? [to, at] : [at, to]) : span)),
          ),
        )
    }
    if (node.kind === 'ahead' || node.kind === 'behind') {
      const body = compileBranches(node.branches, node.kind === 'behind')
      return (at, spans, next) => {
        step()
        let held: Spans | undefined
        const found = body(at, spans, (_, now) => {
          held = now
          return true
        })
        return found !== node.negated && next(at, held ?? spans)
      }
    }
    if (node.kind === 'backref') {
      return (at, spans, next) => {
        const [from, to] = spans[node.group] ?? [0, 0]
        step(1 + to - from)
        const start = back ? at - (to - from) : at
        return start >= 0 && text.startsWith(text.slice(from, to), start) && next(back ? start : at + to - from, spans)
      }
    }
    if (node.kind === 'edge') {
      const isWord = (at: number): boolean => /\w/.test(text.charAt(at))
      const holds = (at: number): boolean => {
        if (node.text === '^') return at === 0
        if (node.text === '$') return at === text.length
        return (isWord(at - 1) !== isWord(at)) === (node.text === EDGES[2])
      }
      return (at, spans, next) => {
        step()
        return holds(at) && next(at, spans)
      }
    }
    const letters = READS.get(node.text) ?? []
    return (at, spans, next) => {
      step()
      return letters.includes(text.charAt(back ? at - 1 : at)) && next(back ? at - 1 : at + 1, spans)
    }
  }

  const match = compileBranches(tree, false)
  const anchored = startsWithCaret(tree)
  return (value) => {
    text = value
    steps = 0
    const none: Spans = Array.from({ length: groups + 1 }, () => undefined)
    try {
      let matched = false
      for (let at = 0; !matched && at <= (anchored ? 0 : value.length); at++) matched = match(at, none, () => true)
      return { matched, steps }
    } catch (error) {
      if (error instanceof GaveUp) return { matched: null, steps }
      throw error
    }
  }
}

/** What is needed to hold the count of a pattern against what a matcher does. */
function examine(tree: Tree): {
  count: (length: number) => number
  stepsOn: (value: string, counted: number) => number
} {
  const pattern = write(tree)
  const parsed = parseRegex(pattern)
  expect(shapeOf(parsed), pattern).toEqual(shapeOf(tree))
  const charsOf = charReader(pattern)
  const compiled = new RegExp(pattern)
  const run = compile(tree)
  return {
    count: (length) => countSteps(parsed, charsOf, length),
    stepsOn: (value, counted) => {
      const { matched, steps } = run(value)
      if (matched !== null && matched !== compiled.test(value)) {
        expect.fail(`the matcher of this test is wrong about ${pattern} on ${JSON.stringify(value)}`)
      }
      if (steps > counted) expect.fail(`${pattern} takes ${steps} on ${JSON.stringify(value)}, not ${counted}`)
      return steps
    },
  }
}

describe('countSteps', () => {
  it('gives up on a pattern with too many ways from part to part', () => {
    const count = (pattern: string): number => countSteps(parseRegex(pattern), charReader(pattern), LENGTH)
    expect(count(`^${'a?'.repeat(60)}x`)).toBeLessThan(Infinity)
    expect(count(`^${'a?'.repeat(64)}x`)).toBe(Infinity)
    // Each lookaround is counted on its own, but the pattern as a whole has one allowance.
    const look = `(?=${'a?'.repeat(45)}x)`
    expect(count(`^${look}`)).toBeLessThan(Infinity)
    expect(count(`^${look}${look}`)).toBe(Infinity)
  })

  // An engine that does not take `(?:^a){1}` for a start tries the pattern at every place.
  it('counts a try at every place of a pattern that starts with `^`', () => {
    const a: Node = { ...PLAIN, kind: 'char', text: 'a' }
    const once: Node = { ...PLAIN, branches: [[START, a]], kind: 'group', quantifier: '{1}' }
    const { count, stepsOn } = examine([[once, END]])
    for (const value of SHORT_VALUES) stepsOn(value, count(value.length))
  })

  it('never counts fewer steps than a matcher takes with any small pattern', () => {
    const trees = smallTrees()
    let close = 0
    for (const tree of trees) {
      const { count, stepsOn } = examine(tree)
      for (const value of ['', 'a', 'aa', 'aaa']) stepsOn(value, count(value.length))
      if (count(4) <= 2 * stepsOn('aaaa', count(4))) close++
    }
    // Control: four in ten counts are at most twice too high. A count that is only high would pass all of the above.
    expect(close / trees.length).toBeGreaterThan(0.4)
  }, 60_000)

  it('never counts fewer steps than a matcher takes with a random one', () => {
    const rng = mulberry32(0x57e95)
    const int = (n: number): number => Math.floor(rng() * n)
    const unit = (): string => Array.from({ length: 1 + int(3) }, () => LETTERS[int(LETTERS.length)]).join('')
    let closest = Infinity

    for (let round = 0; round < 1_000; round++) {
      const { count, stepsOn } = examine(randomTree(rng))
      const few = [0, 1, 2, 3, 4].map(count)
      for (const value of SHORT_VALUES) stepsOn(value, few[value.length] ?? 0)

      const many = count(LENGTH)
      let hardest = { steps: -1, value: '' }
      for (let i = 0; i < 10; i++) {
        // Four values of one unit each, then changes to the one that took the most steps.
        const from = i < 4 ? 0 : int(LENGTH)
        const to = i < 4 ? LENGTH : from + 1 + int(LENGTH - from)
        const fill = unit()
          .repeat(LENGTH)
          .slice(0, to - from)
        const value = hardest.value.slice(0, from) + fill + hardest.value.slice(to)
        const steps = stepsOn(value, many)
        if (steps > hardest.steps) hardest = { steps, value }
      }
      if (hardest.steps > 50 && many / hardest.steps < closest) closest = many / hardest.steps
    }
    // Control: and not only with small ones.
    expect(closest).toBeLessThan(1.1)
  }, 60_000)
})

// SECURITY: JavaScriptCore takes about 8 times V8's time for each step of a pattern that repeats a group a round of
// which can read nothing, and V8's time for the same pattern spelled out. So Bun took 1.2 seconds a check over
// `(?:a?){6}[a-z]+[a-z]$`, which the count let through, on a value of 2,048 characters.
describe('stepWeight', () => {
  const weight = (pattern: string): number => stepWeight(parseRegex(pattern))

  it.each([
    String.raw`(?:a?){6}`,
    String.raw`(?:a?a?){3}`,
    String.raw`(?:(a)?){6}`,
    String.raw`(?:a?){1,6}`,
    String.raw`(?:a*b?){2}`,
    String.raw`(?:\b|a){3}`,
    String.raw`x(?=(?:a?){2})`,
    String.raw`((?:a?){2})?`,
  ])('weighs every step of %s as JavaScriptCore takes it', (pattern) => {
    expect(weight(pattern)).toBe(EMPTY_ROUND_STEPS)
  })

  it.each([
    String.raw`a?a?a?a?a?a?`,
    String.raw`(?:aa?){3}`,
    String.raw`(?:a?)?`,
    String.raw`(?:a?b)+`,
    String.raw`a{0,6}`,
    String.raw`(a|b){2}`,
  ])('CONTROL: %s has no round that can read nothing, and weighs 1', (pattern) => {
    expect(weight(pattern)).toBe(1)
  })
})
