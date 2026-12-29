import { ANY_CHAR, type Chars, type CharsOf } from './regex.chars'
import { type Branches, canBeEmpty, modifiersOf, type Part, partsOf } from './regex.parse'

/** States a pattern may be written out into. A counted repeat that needs more is taken as one without an end. */
const MAX_STATES = 256

/** Links between all states of a pattern. Comparing every two ways through it takes the square of their number. */
const MAX_LINKS = 2_000

/** What the end of a group costs the matcher, in steps of one character. */
export const GROUP_STEPS = 1

/** What a round costs it that it has to keep count of. Measured in V8. */
export const ROUND_STEPS = 8

/**
 * What JavaScriptCore takes for each step, in V8's, of a pattern that repeats a group a round of which can read nothing,
 * as `(?:a?){6}` and `(?:a?a?){3}` do. Bun 1.4 took 1.2 seconds over `(?:a?){6}[a-z]+[a-z]$` on a value of 2,048
 * characters, where Node took 0.15, and over the same pattern spelled out, `a?a?a?a?a?a?[a-z]+[a-z]$`, 0.1. That holds
 * for every step of the pattern, not only for those in the group.
 */
export const EMPTY_ROUND_STEPS = 8

/** The most ranges of characters that V8 tests a class for in the code it compiles. */
const INLINE_RANGES = 16

/**
 * What it costs to try a class of more ranges. Up to Node 25 V8 calls out of the compiled code for it on a value with a
 * character outside Latin-1, which took 7 to 20 nanoseconds a character, where one step takes about half of one.
 */
export const CLASS_CALL_STEPS = 48

/** What a backreference costs for each character it compares, if the case may be ignored. Up to Node 25, 35 to 40 ns. */
export const CASELESS_BACKREF_STEPS = 128

/** How many characters V8 looks ahead when it compiles a pattern, to find the places where a match may start. */
export const LOOKAHEAD = 8

/**
 * What compiling costs for each way to read up to {@link LOOKAHEAD} characters. It took up to 25 nanoseconds a way, and
 * one check can need two compiles: the first value is matched by code made for it after one run on the empty one.
 */
export const LOOKAHEAD_STEPS = 128

/** A place in a pattern: the matcher has just read one of `chars`. The first state is the start. */
interface State {
  readonly index: number
  readonly chars: Chars
  /** The states right before this one, with the number of ways from there. */
  readonly before: Map<State, number>
  readonly after: State[]
  /** Steps it takes to try what follows. */
  tries: number
  /** The repeat without an end around this state, by the index of its first state. The outermost one, if nested. */
  loop: number | null
}

type Way = readonly [state: State, ways: number]

/** A stretch of a pattern, with the states that can read its first and its last character. */
interface Stretch {
  readonly first: readonly Way[]
  readonly last: readonly Way[]
  /** Ways to pass it without reading. */
  readonly skips: number
  /** Steps it takes to try it, up to its first character. */
  readonly tries: number
}

const NOTHING: Stretch = { first: [], last: [], skips: 1, tries: 0 }

/**
 * The most steps a matcher that backtracks can take with a pattern, on any value of up to `length` characters.
 * A step that V8 takes much longer over, such as a class of many ranges, counts as several. The tests hold the count
 * against a matcher that takes every step, and it must never be the lower one. It is often a few times too high.
 * Anything but a finite number means there is no useful limit.
 *
 * A matcher that has to answer no tries every way to read the value. So its steps are the number of ways to be in a
 * state at a place in the value, times what it tries from there, added up over every state and place.
 */
export function countSteps(pattern: Branches, charsOf: CharsOf, length: number): number {
  const caseless = modifiersOf(pattern).has('i')
  const known = new Map<Part, number>()
  let links = 0

  /** `places` is the number of places other than the first where the pattern is tried and fails before it reads. */
  const stepsOf = (branches: Branches, anywhere: boolean, places: number): number => {
    const { needed, tail } = cutTail(branches, length)
    const states = writeOut(needed, anywhere, charsOf, caseless, stepsOfLook)
    links += states.reduce((total, state) => total + state.after.length, 0)
    if (links > MAX_LINKS) return Infinity
    return boundSteps(states, length) + tail + places * (states[0]?.tries ?? 0)
  }

  const stepsOfLook = (look: Part): number => {
    let steps = known.get(look)
    if (steps === undefined) {
      steps = 1 + stepsOf(look.kind === 'behind' ? reverse(look.branches) : look.branches, false, 0)
      known.set(look, steps)
    }
    return steps
  }

  // SECURITY: `(?m:` lets a `^` match after every line break.
  if (!startsAtStart(pattern) || modifiersOf(pattern).has('m')) return stepsOf(pattern, true, 0)
  // An engine that does not take `(?:^a){1}` for a start tries it at every other place too, and fails there at once.
  const plain = pattern.every(([first]) => first?.kind === 'edge')
  return stepsOf(pattern, false, plain ? 0 : length)
}

/**
 * The most ways V8 follows when it compiles a pattern: every way to read up to {@link LOOKAHEAD} characters from any
 * state, in the pattern and in each of its lookarounds. A way through parts that can be passed without reading, like
 * `(|)`, is one more way.
 */
export function countWaysAhead(pattern: Branches, charsOf: CharsOf): number {
  const caseless = modifiersOf(pattern).has('i')
  const known = new Map<Part, number>()

  const waysIn = (branches: Branches): number => {
    let inLooks = 0
    const states = writeOut(branches, false, charsOf, caseless, (look) => {
      let ways = known.get(look)
      if (ways === undefined) {
        ways = waysIn(look.kind === 'behind' ? reverse(look.branches) : look.branches)
        known.set(look, ways)
      }
      inLooks += ways
      return 0
    })
    let ahead = states.map(() => 1)
    let ways = states.length
    for (let read = 0; read < LOOKAHEAD; read++) {
      const last = ahead
      ahead = states.map((state) =>
        state.after.reduce((total, next) => total + (next.before.get(state) ?? 0) * (last[next.index] ?? 0), 0),
      )
      for (const count of ahead) ways += count
    }
    return inLooks + ways
  }

  return waysIn(pattern)
}

/**
 * What each step of `pattern` costs on the slowest runtime, in the steps {@link countSteps} counts:
 * {@link EMPTY_ROUND_STEPS} when it repeats a group, at any depth, a round of which can read nothing, else 1.
 * NOTE: a part that can never read, such as `(?:\b)+`, is refused on its own before the count.
 */
export function stepWeight(pattern: Branches): number {
  const emptyRound = (part: Part): boolean =>
    part.kind === 'group' && part.max > 1 && part.branches.some((branch) => branch.every(canBeEmpty))
  return partsOf(pattern).some(emptyRound) ? EMPTY_ROUND_STEPS : 1
}

/** What each round of a repeat costs on top of what it reads. `a+`, `a*` and `a?` need no count. */
function roundSteps({ kind, min, max }: Part): number {
  return max > 1 && (kind === 'group' || min > 1 || max !== Infinity) ? ROUND_STEPS : 0
}

/**
 * Cuts off the end that cannot fail, like the last `.*` of `^a.*`: the matcher reads it once and is done.
 * `tail` is the number of steps that takes.
 */
function cutTail(branches: Branches, length: number): { readonly needed: Branches; readonly tail: number } {
  // The last step is the try that finds the end.
  const readOn = (part: Part): number =>
    Math.min(part.max - part.min, length) + Math.min(part.max, length) * roundSteps(part) + 1
  let tail = 0
  const needed = branches.map((parts) => {
    const kept = [...parts]
    let steps = 0
    let last = kept.pop()
    while (last?.kind === 'char' && last.min === 0) {
      steps += readOn(last)
      last = kept.pop()
    }
    if (last?.kind === 'char') {
      steps += readOn(last)
      kept.push({ ...last, max: last.min })
    } else if (last?.kind === 'group' && last.max === 1) {
      // Left out or read, the group ends the pattern.
      const inner = cutTail(last.branches, length)
      steps += inner.tail
      kept.push({ ...last, branches: inner.needed })
    } else if (last !== undefined) {
      kept.push(last)
    }
    tail = Math.max(tail, steps)
    return kept
  })
  return { needed, tail }
}

/** What a lookbehind holds, in the order the matcher reads it: from its end to its start. */
function reverse(branches: Branches): Branches {
  return branches.map((parts) =>
    parts.map((part) => (part.kind === 'group' ? { ...part, branches: reverse(part.branches) } : part)).reverse(),
  )
}

/** Whether every branch begins with `^`. Any other pattern is tried at each place in the value. */
function startsAtStart(branches: Branches): boolean {
  return branches.every(([part]) => {
    if (part?.kind === 'group') return part.min === 1 && part.max === 1 && startsAtStart(part.branches)
    return part?.source === '^'
  })
}

/**
 * Writes a pattern out into states that read one character each, with every counted round on its own.
 * `caseless` says whether a modifier of the pattern can make a backreference ignore case.
 */
function writeOut(
  pattern: Branches,
  anywhere: boolean,
  charsOf: CharsOf,
  caseless: boolean,
  stepsOfLook: (look: Part) => number,
): readonly State[] {
  const states: State[] = []
  const empty = new Map<Part, Stretch>()

  const addState = (chars: Chars): State => {
    const state: State = { after: [], before: new Map(), chars, index: states.length, loop: null, tries: 0 }
    states.push(state)
    return state
  }

  const join = (last: readonly Way[], next: Stretch): void => {
    for (const [from, out] of last) {
      from.tries += out * next.tries
      for (const [to, into] of next.first) {
        const ways = to.before.get(from)
        if (ways === undefined) from.after.push(to)
        to.before.set(from, (ways ?? 0) + out * into)
      }
    }
  }

  const times = (ways: readonly Way[], factor: number): readonly Way[] =>
    factor === 0 ? [] : ways.map(([state, count]): Way => [state, count * factor])

  const then = (a: Stretch, b: Stretch): Stretch => {
    join(a.last, b)
    return {
      first: [...a.first, ...times(b.first, a.skips)],
      last: [...b.last, ...times(a.last, b.skips)],
      skips: a.skips * b.skips,
      tries: a.tries + a.skips * b.tries,
    }
  }

  const either = (a: Stretch, b: Stretch): Stretch => ({
    first: [...a.first, ...b.first],
    last: [...a.last, ...b.last],
    skips: a.skips + b.skips,
    tries: a.tries + b.tries,
  })

  /** Adds `steps` to every way out of a stretch. */
  const charge = (stretch: Stretch, steps: number): Stretch => {
    for (const [state, ways] of stretch.last) state.tries += ways * steps
    return { ...stretch, tries: stretch.tries + stretch.skips * steps }
  }

  const write = (branches: Branches): Stretch =>
    branches.map((parts) => parts.map(writeRounds).reduce((all, next) => then(all, next), NOTHING)).reduce(either)

  const writeOnce = (part: Part): Stretch => {
    if (part.kind === 'edge') return { ...NOTHING, tries: 1 }
    if (part.kind === 'ahead' || part.kind === 'behind') return { ...NOTHING, tries: stepsOfLook(part) }
    if (part.kind === 'group') return charge(write(part.branches), GROUP_STEPS)
    const state = addState(charsOf(part))
    if (part.kind === 'char') {
      const tries = charsOf.rangesOf(part) > INLINE_RANGES ? CLASS_CALL_STEPS : 1
      return { first: [[state, 1]], last: [[state, 1]], skips: 0, tries }
    }
    // A backreference reads a text of any length, the empty one too.
    const read: Stretch = {
      first: [[state, 1]],
      last: [[state, 1]],
      skips: 0,
      tries: caseless ? CASELESS_BACKREF_STEPS : 1,
    }
    return { ...writeEndless(read, state.index), skips: 1 }
  }

  /** Lets a round follow itself. `start` is the index of its first state. */
  const writeEndless = (round: Stretch, start: number): Stretch => {
    join(round.last, round)
    for (const state of states.slice(start)) state.loop = start
    // In `(a?)+` the first round can read nothing before the next one starts again.
    const starts = 1 + round.skips
    return { ...round, first: times(round.first, starts), tries: round.tries * starts }
  }

  const writeRounds = (part: Part): Stretch => {
    if (part.max === 0) return NOTHING
    const known = empty.get(part)
    if (known !== undefined) return known
    const writeRound = (): Stretch => charge(writeOnce(part), roundSteps(part))
    const start = states.length
    const rounds = [writeRound()]
    const width = states.length - start
    const wanted = part.max === Infinity ? Math.max(part.min, 1) : part.max
    const fits = wanted === 1 || start + Math.max(width, 1) * wanted <= MAX_STATES
    // SECURITY: a repeat without an end allows all that a counted one does, so it can stand in for it. Not if a round
    // can read nothing: then the rounds have more ways.
    if (!fits && rounds.some((round) => round.skips > 0)) return { ...NOTHING, tries: Infinity }
    const count = fits ? wanted : 1
    while (rounds.length < count) rounds.push(writeRound())
    const written = rounds.reduceRight((rest, round, i) => {
      const last = i === count - 1 && (part.max === Infinity || !fits)
      const body = last ? writeEndless(round, states.length - width) : round
      // A round that does not have to be there must read something.
      return i < part.min ? then(body, rest) : { ...then({ ...body, skips: 0 }, rest), skips: 1 }
    }, NOTHING)
    // SECURITY: a part without states does not count towards MAX_STATES, so the rounds in `((){99}){99}` would multiply.
    if (states.length === start) empty.set(part, written)
    return written
  }

  const start = addState(ANY_CHAR)
  if (anywhere) {
    start.loop = start.index
    join([[start, 1]], { first: [[start, 1]], last: [], skips: 0, tries: 0 })
  }
  join([[start, 1]], write(pattern))
  return states
}

/**
 * A number that grows with the length of the value. Entry `i` counts what leaves `i` places in the value open, and a
 * value of `n` characters holds up to `n^i / i!` of each.
 */
type Growth = readonly number[]

/** The ways to be in a state: at one place in the value, and over all places. */
interface Count {
  readonly now: Growth
  readonly all: Growth
}

interface Link {
  readonly from: State
  readonly to: State | null
  readonly ways: number
}

function plus(a: Growth, b: Growth, factor = 1): Growth {
  return Array.from({ length: Math.max(a.length, b.length) }, (_, i) => (a[i] ?? 0) + (b[i] ?? 0) * factor)
}

function larger(a: Growth, b: Growth, factor: number): Growth {
  return Array.from({ length: Math.max(a.length, b.length) }, (_, i) => Math.max(a[i] ?? 0, (b[i] ?? 0) * factor))
}

/** Adds up what holds at one place over all places, when they are at least `gap` characters apart. */
function overAll(now: Growth, gap: number): Growth {
  return plus(now, [0, ...now], 1 / gap)
}

/** Adds up the steps from every state, over every value at once. */
function boundSteps(states: readonly State[], length: number): number {
  const size = states.length

  /**
   * Follows two ways through one text at once, from each of `pairs`, and marks the states they can be in together.
   * With `loop` it stays in there and answers whether two different ways lead to the same state.
   */
  const walk = (pairs: [State, State][], marks: Uint8Array, loop: number | null): boolean => {
    for (const [p, q] of pairs) {
      for (const a of p.after) {
        for (const b of q.after) {
          if (loop !== null && (a.loop !== loop || b.loop !== loop)) continue
          const at = a.index * size + b.index
          if (marks[at] !== 0 || (loop !== null && a === b && p === q)) continue
          const share = (a.chars & b.chars) !== 0n
          if (share && loop !== null && a === b) return true
          marks[at] = marks[b.index * size + a.index] = share ? 1 : 2
          if (share) pairs.push([a, b])
        }
      }
    }
    return false
  }

  const marks = new Uint8Array(size * size)
  const together = (a: State, b: State): boolean => marks[a.index * size + b.index] === 1
  const [start] = states
  if (start === undefined) return 0
  marks[0] = 1
  walk([[start, start]], marks, null)

  const used = states.filter((state) => together(state, state))
  const loops = new Map<number, State[]>()
  for (const state of used) {
    if (state.loop !== null) loops.set(state.loop, [...(loops.get(state.loop) ?? []), state])
  }

  // SECURITY: a repeat that can read one text in two ways has twice as many with every round.
  for (const [loop, inside] of loops) {
    const doubled = inside.some((state) =>
      Array.from(state.before).some(([from, ways]) => from.loop === loop && ways > 1),
    )
    if (
      doubled ||
      walk(
        inside.map((state) => [state, state]),
        new Uint8Array(size * size),
        loop,
      )
    )
      return Infinity
  }

  const least = (a: Growth, b: Growth): Growth => (evaluate(a) <= evaluate(b) ? a : b)
  const evaluate = (growth: Growth): number => {
    let term = 1
    return growth.reduce((total, count, i) => {
      const value = total + count * term
      term *= length / (i + 1)
      return value
    }, 0)
  }

  /** The fewest characters between two places where one of `targets` is in use. */
  const gapOf = (targets: readonly State[]): number => {
    const seen = new Set<State>()
    let level = targets
    for (let gap = 1; level.length > 0; gap++) {
      const next: State[] = []
      for (const state of level.flatMap((target) => [...target.before.keys()])) {
        if (seen.has(state) || !together(state, state)) continue
        if (targets.some((target) => together(state, target))) return gap
        seen.add(state)
        next.push(state)
      }
      level = next
    }
    return Infinity
  }

  const counts = new Map<State, Count>()
  /** The ways into each loop from outside, over all places. */
  const entered = new Map<number, Growth>()

  /** The ways that come in over `links`. One of `targets` is in use at every place where that happens. */
  const arrive = (links: readonly Link[], targets: readonly State[]): Count => {
    let flow: Growth = []
    const groups: { readonly states: State[]; now: Growth }[] = []
    for (const { from, to, ways } of links) {
      const count = counts.get(from)
      // SECURITY: states are counted in order, so this one is known. If not, there is no limit to give.
      if (count === undefined) return { all: [Infinity], now: [Infinity] }
      // A way that leaves its loop leaves it once, if it cannot stay there while another part of it is in `to`.
      const leaves = to !== null && from.loop !== null && loops.get(from.loop)?.every((state) => !together(state, to))
      flow = plus(flow, (leaves && from.loop !== null ? entered.get(from.loop) : undefined) ?? count.all, ways)
      // Of states that are never in use at once, only the one with the most ways counts.
      const group = groups.find(({ states: others }) => others.every((other) => !together(other, from)))
      if (group === undefined) {
        groups.push({ now: plus([], count.now, ways), states: [from] })
      } else {
        group.states.push(from)
        group.now = larger(group.now, count.now, ways)
      }
    }
    const now = least(
      groups.reduce((total: Growth, group) => plus(total, group.now), []),
      flow,
    )
    // PERF: what holds at one place is never more than the sum. When the two are equal, no gap can lower it.
    const all = evaluate(now) < evaluate(flow) ? least(flow, overAll(now, gapOf(targets))) : flow
    return { all, now }
  }

  const linksInto = (to: State): Link[] =>
    Array.from(to.before, ([from, ways]) => ({ from, to, ways })).filter(({ from }) => together(from, from))
  const sourcesOf = (links: readonly Link[]): State[] => [...new Set(links.map(({ from }) => from))]

  counts.set(start, { all: start.loop === null ? [1] : [1, 1], now: [1] })
  for (const state of used) {
    if (counts.has(state)) continue
    if (state.loop === null) {
      counts.set(state, arrive(linksInto(state), [state]))
      continue
    }
    const inside = loops.get(state.loop) ?? []
    const entries = inside.flatMap(linksInto).filter(({ from }) => from.loop !== state.loop)
    // Ways that come in while others are still inside add up. If that cannot be, only the latest ones are inside.
    const adding = entries.filter(({ from }) => inside.some((other) => together(from, other)))
    const replacing = entries.filter((link) => !adding.includes(link))
    const now = plus(arrive(adding, sourcesOf(adding)).all, arrive(replacing, sourcesOf(replacing)).now)
    entered.set(state.loop, arrive(entries, sourcesOf(entries)).all)
    for (const other of inside) counts.set(other, { all: overAll(now, gapOf([other])), now })
  }

  const links = used.map((from): Link => ({ from, to: null, ways: from.tries }))
  return evaluate(arrive(links, used).all)
}
