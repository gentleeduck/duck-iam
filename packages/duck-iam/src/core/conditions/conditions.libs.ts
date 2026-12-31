import { iamRegisterSharedCache } from '../../shared/shared-caches'
import { throwIamError } from '../errors'
import { toErrorText } from '../errors/normalize'
import { resolve } from '../resolve'
import { hasEmptySegment, resolveHeld } from '../resolve/resolve'
import { type AccessControl, type IamPrimitives, type IamRequest, iamIsAttributeValue, iamIsScalar } from '../types'
import { type CharsOf, charReader } from './regex/regex.chars'
import { type Branches, type Part, parseRegex, partsOf } from './regex/regex.parse'
import { countSteps, countWaysAhead, LOOKAHEAD_STEPS, stepWeight } from './regex/regex.steps'

/**
 * Max `matches` pattern length.
 * SECURITY: ReDoS patterns are tiny (`(a+)+$`), so a tight bound costs nothing and limits attacker rope.
 */
export const MAX_REGEX_LENGTH = 128

/**
 * Max `matches` input length in UTF-16 code units, the unit backtracking work scales with.
 * SECURITY: bounds backtracking a missed pattern can cause; longer input throws `IAM_CONDITION_REGEX_INPUT_TOO_LARGE`.
 */
export const MAX_REGEX_INPUT_LENGTH = 2048

/** Operators that read only the field; an operand on them is meaningless. */
export const VALUELESS_OPERATORS: ReadonlySet<string> = new Set(['exists', 'not_exists'])

/**
 * Operand type each listed operator compares against; unlisted operators accept any scalar.
 * NOTE: `validate.libs` imports this table, so write-time and read-time checks cannot drift.
 */
export const OPERAND_TYPES: ReadonlyMap<string, 'array' | 'number' | 'scalar' | 'string' | 'temporal'> = new Map([
  // SECURITY: `eq`/`neq` are `===`/`!==`, so an object operand would make `eq` always false and `neq` always true.
  ['eq', 'scalar'],
  ['neq', 'scalar'],
  ['in', 'array'],
  ['nin', 'array'],
  // SECURITY: the operand is the scalar looked for; without these entries `not_contains` answers `true`
  // for any non-scalar operand.
  ['contains', 'scalar'],
  ['not_contains', 'scalar'],
  ['subset_of', 'array'],
  ['superset_of', 'array'],
  ['gt', 'number'],
  ['gte', 'number'],
  ['lt', 'number'],
  ['lte', 'number'],
  ['starts_with', 'string'],
  ['ends_with', 'string'],
  ['matches', 'string'],
  ['before', 'temporal'],
  ['after', 'temporal'],
])

/**
 * Whether `value` is a scalar JSON writes as it is: a string, a boolean, `null` or a finite number.
 * SECURITY: every adapter but memory writes a row as JSON, which writes `NaN`, `Infinity` and `-Infinity` as `null`.
 * `eq null` and `in [null]` match a subject that lacks the attribute, so the store held a rule that let in more than
 * the one checked.
 */
function isKeptScalar(value: unknown): boolean {
  return typeof value === 'number' ? Number.isFinite(value) : iamIsScalar(value)
}

/**
 * Longest text a list that the request hands `in`, `nin`, `subset_of` or `superset_of` may hold, in UTF-16 code units:
 * the field, or the operand a `$`-reference reads. A list a rule is written with is the author's, and may hold more.
 * SECURITY: V8 hashes no more of a text than this, so a `Set` of longer texts of one length puts them all in one place.
 * On Node a `superset_of` over 2,048 labels of 16,384 characters, from a 32 MiB body, took 1.7 seconds a check.
 */
export const MAX_LIST_TEXT_LENGTH = 16_383

/** Whether `item` is text longer than {@link MAX_LIST_TEXT_LENGTH}. */
function isLongText(item: unknown): boolean {
  return typeof item === 'string' && item.length > MAX_LIST_TEXT_LENGTH
}

/**
 * Whether `value` is a list of {@link isKeptScalar} items.
 * SECURITY: read by index, so a hole is read as `undefined` and refused. JSON writes a hole as `null`, and `every`
 * passes over one.
 */
function isKeptList(value: unknown): boolean {
  if (!Array.isArray(value)) return false
  for (let i = 0; i < value.length; i++) if (!isKeptScalar(value[i])) return false
  return true
}

/**
 * Whether `value` has the operand type `kind`, as JSON writes it, so that what is checked is what a store reads back.
 * NOTE: the validators and the evaluator both ask this, so a row the write path refuses is refused on read too.
 */
export function operandHasType(kind: 'array' | 'number' | 'scalar' | 'string' | 'temporal', value: unknown): boolean {
  switch (kind) {
    case 'array':
      // SECURITY: elements too, since `includes` never matches an object element and the rule would retire.
      return isKeptList(value)
    case 'number':
      return typeof value === 'number' && Number.isFinite(value)
    case 'scalar':
      return isKeptScalar(value)
    case 'string':
      return typeof value === 'string'
    case 'temporal':
      // SECURITY: text only in a form {@link dateTextEpoch} reads, so a literal the evaluator would read by the zone of
      // the server, or read at all though it is no date, is refused where it is written.
      return typeof value === 'string' ? Number.isFinite(dateTextEpoch(value)) : Number.isFinite(value)
  }
}

/** What an operand of each type must be, as a refusal says it. */
export const OPERAND_WANTED: Readonly<Record<'array' | 'number' | 'scalar' | 'string' | 'temporal', string>> = {
  array: 'a list of strings, booleans, null or finite numbers',
  number: 'a finite number',
  scalar: 'a string, a boolean, null or a finite number',
  string: 'a string',
  temporal: 'a finite number or a date string',
}

/**
 * What is wrong with `value` as an operand of type `kind`, to follow "the operand" or "the value", or `undefined` when
 * {@link operandHasType} takes it. A list names its first bad item and where it stands.
 * NOTE: the evaluator and the validators both say it, and only on the way to a refusal.
 */
export function operandProblem(
  kind: 'array' | 'number' | 'scalar' | 'string' | 'temporal',
  value: unknown,
): string | undefined {
  if (operandHasType(kind, value)) return undefined
  if (kind === 'array' && Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      if (!(i in value)) return `has a hole at index ${i}`
      if (!isKeptScalar(value[i])) return `holds ${valueKind(value[i])} at index ${i}`
    }
  }
  if (kind === 'temporal' && typeof value === 'string') return dateTextProblem(value)
  return `is ${valueKind(value)}`
}

/** What a refusal says of the text at `i` in `list`, which is longer than {@link MAX_LIST_TEXT_LENGTH}. */
function longTextProblem(list: readonly unknown[], i: number): string {
  return `holds text of ${String(list[i]).length} characters at index ${i}, over the ${MAX_LIST_TEXT_LENGTH} a list may hold`
}

/** How a refusal names what `v` is: `NaN`, `Infinity` and `null` by name, anything else by its kind. */
function valueKind(v: unknown): string {
  if (v === null || v === undefined || (typeof v === 'number' && !Number.isFinite(v))) return String(v)
  return kindOf(v)
}

/** LRU capacity of every compiled-regex cache, process-wide or per-Engine. */
export const REGEX_CACHE_MAX = 256

/**
 * Process-wide LRU of compiled patterns, used when no per-instance cache is passed.
 * NOTE: multi-tenant deployments should pass per-Engine caches so tenants cannot evict each other.
 */
export const regexCache = new Map<string, RegExp>()

/**
 * The patterns {@link getCachedRegex} refused, kept beside each regex cache: the first {@link REGEX_CACHE_MAX} met. A
 * refusal is final, since the guard judges the pattern alone and an invalid pattern never compiles.
 * SECURITY: a full set keeps what it holds and takes no more. Pushing out the one met longest ago, as the cache of
 * compiled patterns does, would let a policy with one refused pattern more than the set holds, met in turn on every
 * check, push out each just before it comes round again, so that every check ran the guard on every one. One set per
 * cache, so one tenant's refusals cannot crowd out another's; it goes when its cache does.
 */
const refusedPatterns = new WeakMap<Map<string, RegExp>, Set<string>>()

/** The refusals kept beside `cache`. */
function refusedFor(cache: Map<string, RegExp>): Set<string> {
  let refused = refusedPatterns.get(cache)
  if (refused === undefined) {
    refused = new Set()
    refusedPatterns.set(cache, refused)
  }
  return refused
}

/**
 * Counts the calls to {@link clearRegexCache}. What a condition keeps of its pattern holds the count it was kept under,
 * so a clear makes every condition ask its cache again.
 */
let regexGeneration = 0

/**
 * Most verdicts {@link detectCatastrophicRegex} keeps, by the text of the pattern. A pattern it reads has at most
 * {@link MAX_REGEX_LENGTH} characters, so a full set holds a few megabytes at the most.
 */
export const PATTERN_VERDICT_MAX = 4_096

/**
 * The verdict of {@link detectCatastrophicRegex} on each pattern it has judged: the reason it refused it, or `null`. The
 * first {@link PATTERN_VERDICT_MAX} met, process-wide, and the first met are kept, as {@link refusedPatterns} keeps its own.
 * PERF: the guard takes up to tens of milliseconds a pattern, and a pattern is judged again wherever a new object holds it.
 * A reload hands the engine new rows, so with more patterns than one cache holds every rebuild of the table judged every
 * one again: 1.0 s for a policy of 1,300 patterns. Each validator call over a stored row, and each engine, did the same.
 * SECURITY: the verdict is read from the pattern alone, the same in every engine and every call, so it is kept by its
 * text and no cache can answer for it. Never handed out. A pattern that is not kept is judged each time it is met, as before.
 */
const patternVerdicts = new Map<string, string | null>()

/**
 * Clears the process-wide regex cache, its refusals and the guard's verdicts; per-instance caches passed to
 * {@link getCachedRegex} are untouched.
 */
export function clearRegexCache(): void {
  regexCache.clear()
  refusedPatterns.get(regexCache)?.clear()
  patternVerdicts.clear()
  regexGeneration++
}
iamRegisterSharedCache(clearRegexCache)

/** Max unbounded quantifiers (`+`, `*`, `{n,}`) in one `matches` pattern before it is refused. */
export const MAX_UNBOUNDED_QUANTIFIERS = 4

/**
 * Longest allowed run of unbounded quantifiers competing for the same characters.
 * A run of length k backtracks O(n^k), so the run sets the cost, not the total count.
 */
export const MAX_OVERLAPPING_UNBOUNDED_CHAIN = 2

/** Largest bound allowed in `{n,m}` (upper) or `{n,}` (lower); the matcher can walk that many iterations. */
export const MAX_BOUNDED_QUANTIFIER = 1_000

/**
 * Most steps a pattern may take on a value of {@link MAX_REGEX_INPUT_LENGTH} characters, as {@link countSteps} bounds
 * them. The slowest patterns this lets through took up to 0.6 seconds on Node 22 to 26. A pattern that repeats a group a
 * round of which can read nothing counts each step 8 times (`EMPTY_ROUND_STEPS`), as Bun takes that much longer over it.
 */
export const MAX_REGEX_STEPS = 500_000_000

/**
 * Static ReDoS screen for a policy-supplied `matches` pattern, run before the pattern first runs, which compiles it.
 * SECURITY: errs toward refusing; a refused pattern fails closed, a missed one stalls the process.
 * PERF: the verdict is kept by the text of the pattern; see {@link patternVerdicts}.
 * @returns `{ safe: true }`, or `{ safe: false, reason }` naming the most specific shape found.
 */
export function detectCatastrophicRegex(pattern: string): { safe: boolean; reason?: string } {
  if (typeof pattern !== 'string') return { safe: false, reason: 'pattern must be a string' }
  if (pattern.length > MAX_REGEX_LENGTH) {
    return {
      safe: false,
      reason: `pattern length ${pattern.length} exceeds MAX_REGEX_LENGTH (${MAX_REGEX_LENGTH})`,
    }
  }
  let reason = patternVerdicts.get(pattern)
  if (reason === undefined) {
    const branches = parseRegex(pattern)
    const charsOf = charReader(pattern)
    reason =
      findRiskyPart(partsOf(branches)) ??
      findAdjacentRepeats(branches, charsOf) ??
      findRepeatChain(branches, charsOf) ??
      findLateStart(branches) ??
      findTooManySteps(branches, charsOf) ??
      // Last, so a pattern refused for this alone is one that 6.0.0 accepted; see `isReadableWhenStored`.
      findMisreadModifier(branches)
    if (patternVerdicts.size < PATTERN_VERDICT_MAX) patternVerdicts.set(pattern, reason)
  }
  return reason === null ? { safe: true } : { safe: false, reason }
}

/** What {@link detectCatastrophicRegex} answers for a pattern {@link findMisreadModifier} refuses. */
export const MISREAD_MODIFIER_REASON =
  'a modifier group that names `i` (e.g. `^(?i:admin)$`) - V8 before 15.0, as on Node 24 and 25, Deno and Cloudflare ' +
  'Workers, does not always apply it, and each runtime folds letters past ASCII by its own Unicode tables; write both ' +
  'cases out, as `^[Aa][Dd][Mm][Ii][Nn]$`'

/**
 * Finds a modifier group that names `i`, as `(?i:`, `(?is:` or `(?-i:` do, at any depth.
 * SECURITY: a pattern must decide the same on every runtime, and such a group does not. V8 14.8 and older read a class
 * in a later branch with the case told apart, so `^(?i:admin|[a-z]+-ops)$` missed `DEV-OPS` on Node 25 and Workers and
 * skipped the deny on it. Deno, and Node 25 once it has compiled about 17,000 patterns, read a group of one branch with
 * the case told apart too. And past ASCII each runtime folds case by its own Unicode tables: Bun 1.4 lacks five pairs
 * of Unicode 16, so `(?i:[\u0180-\u024f])` skipped `\ua7dc` there, and Deno, Workers and Bun lack the pairs of Unicode 17
 * that Node 25 has. Both cases written out read the same on all of them.
 */
function findMisreadModifier(branches: Branches): string | null {
  for (const part of partsOf(branches)) {
    if (part.kind === 'group' && /^\(\?[a-z-]*i[a-z-]*:/.test(part.source)) return MISREAD_MODIFIER_REASON
  }
  return null
}

/**
 * Finds a `^` after a part that can read a character, as in `a?^b`. It can only match where all of those read nothing,
 * so the pattern means what it does with them left out: `a?^b` is `^b`. Moving the `^` to the front, as `^a?b`, lets the
 * part read, and matches more.
 * SECURITY: V8 then takes every part before it to read 255 characters. With a count such as `a{4}` and a capture among
 * optional parts, a pattern of 117 characters took 0.4 seconds to compile on Node 22 to 25. A lookbehind reads
 * backwards and is not slowed, nor is a `$`. A `(?m:^)` is judged too: Node 24 and 25 do not always apply a modifier
 * where it stands.
 */
function findLateStart(branches: Branches): string | null {
  // `read` tells whether a part before `branches` can have read a character.
  const late = (branches: Branches, read: boolean): boolean =>
    branches.some((parts) => {
      let before = read
      for (const part of parts) {
        if (part.kind === 'edge' && part.source === '^' && before) return true
        if (part.kind === 'ahead' && late(part.branches, before)) return true
        // A lookahead in a lookbehind reads forwards again, from a place the lookbehind may have read past.
        if (
          part.kind === 'behind' &&
          partsOf(part.branches).some((look) => look.kind === 'ahead' && late(look.branches, true))
        ) {
          return true
        }
        // A second round starts where the first one ended.
        if (part.kind === 'group' && late(part.branches, before || (part.max > 1 && canRead(part)))) return true
        before ||= canRead(part)
      }
      return false
    })

  return late(branches, false) ? LATE_START : null
}

/** Whether a part can read a character. `^`, `\b` and a lookaround read none, nor does a group of only those. */
function canRead(part: Part): boolean {
  return (
    part.max > 0 &&
    (part.kind === 'char' ||
      part.kind === 'backref' ||
      (part.kind === 'group' && part.branches.some((parts) => parts.some(canRead))))
  )
}

/** Whether a part can repeat more than once, and not always equally often: `+`, `*`, `{n,}` and `{n,m}`. */
function isRange(part: Part): boolean {
  return part.max > 1 && part.max !== part.min
}

/** Judges each part on its own: what it repeats, and how often. */
function findRiskyPart(parts: readonly Part[]): string | null {
  // First, so `(\w+)\1+` gets this reason.
  if (parts.some((part) => part.kind === 'backref' && (part.min !== 1 || part.max !== 1))) return 'backref-quantifier'

  // SECURITY: such a loop means the same written once. Bun 1.4 runs every step of a pattern that holds one about six
  // times slower than Node does: a pattern the step count let through took 1.1 seconds there. A loop that may read is
  // weighed in the count instead; see `stepWeight`.
  if (parts.some((part) => part.max > 1 && !canRead(part))) return NO_READ_LOOP

  // NOTE: only a repeated group in the body is refused; `^(?!.*admin)` is linear and a common deny guard.
  const looks = parts.filter((part) => part.kind === 'ahead' || part.kind === 'behind')
  const held = looks.flatMap((look) => partsOf(look.branches))
  if (held.some((part) => part.branches.length > 0 && part.max === Infinity)) return 'lookaround-with-quantified-group'

  // The exact `{n}` is fine.
  const ranges = parts.filter(isRange)
  if (ranges.some((part) => (part.max === Infinity ? part.min : part.max) > MAX_BOUNDED_QUANTIFIER)) {
    return 'bounded-large-quantifier'
  }

  for (const group of ranges) {
    const body = partsOf(group.branches)
    if (body.some(isRange)) return 'nested quantifier (e.g. `(a+)+`) - catastrophic backtracking risk'
    if ([group, ...body].some((part) => part.branches.length > 1)) {
      return 'alternation inside a quantified group - catastrophic backtracking risk'
    }
  }

  const unbounded = parts.filter((part) => part.max === Infinity).length
  return unbounded > MAX_UNBOUNDED_QUANTIFIERS
    ? `${unbounded} unbounded quantifiers exceed limit of ${MAX_UNBOUNDED_QUANTIFIERS}`
    : null
}

/** Whether two repeats can read the same character, or repeat the same group. */
function overlap(a: Part, b: Part, charsOf: CharsOf): boolean {
  return a.source === b.source || (charsOf(a) & charsOf(b)) !== 0n
}

/** Finds unbounded quantifiers side by side that can read the same character (`a+a+`, `.*.*`). */
function findAdjacentRepeats(branches: Branches, charsOf: CharsOf): string | null {
  for (const parts of branches) {
    let before: Part | undefined
    for (const part of parts) {
      if (before?.max === Infinity && part.max === Infinity && overlap(before, part, charsOf)) {
        return `adjacent unbounded quantifiers over overlapping characters (\`${before.source}\` then \`${part.source}\`) - polynomial backtracking risk`
      }
      before = part
    }
  }
  return null
}

/**
 * Finds more than {@link MAX_OVERLAPPING_UNBOUNDED_CHAIN} unbounded quantifiers competing for the same characters.
 * A separator links two of them only if optional or matched with both: `.*\/.*\/.*` links, `[a-z]+@[a-z]+` does not.
 */
function findRepeatChain(branches: Branches, charsOf: CharsOf): string | null {
  for (const parts of branches) {
    let chain: Part[] = []
    let separators: Part[] = []
    for (const part of parts) {
      if (part.kind === 'edge') continue
      if (part.max !== Infinity) {
        separators.push(part)
        continue
      }
      const before = chain.at(-1)
      const linked =
        before !== undefined &&
        overlap(before, part, charsOf) &&
        separators.every((sep) => sep.min === 0 || (charsOf(sep) & charsOf(before) & charsOf(part)) !== 0n)
      chain = linked ? [...chain, part] : [part]
      separators = []
      if (chain.length > MAX_OVERLAPPING_UNBOUNDED_CHAIN) {
        const names = chain.map(({ source }) => `\`${source}\``).join(' then ')
        return `${MAX_OVERLAPPING_UNBOUNDED_CHAIN + 1}+ unbounded quantifiers competing for the same characters (${names}) - polynomial backtracking risk`
      }
    }
  }
  return null
}

const TOO_MANY_STEPS =
  'too many ways to split a value between its parts (e.g. `.*foo.*$` or `(\\d+)(\\d+)x`) - backtracking risk'
const SLOW_TO_COMPILE = 'too many ways to read 8 characters in a row (e.g. 30 optional letters) - slow to compile'
const NO_READ_LOOP = 'a repeated part that reads no character (e.g. `(?:\\b)+`) - write it once; slow on Bun'
/**
 * What {@link detectCatastrophicRegex} answers for a pattern that only the weight of {@link stepWeight} takes past
 * {@link MAX_REGEX_STEPS}. 6.0.0 accepted every such pattern, as it did those {@link MISREAD_MODIFIER_REASON} names.
 */
export const EMPTY_ROUND_REASON =
  'a repeated group a round of which can read nothing (e.g. `(?:a?){6}`), with many ways to split a value - slow on ' +
  'Bun; write `a{0,6}`, or spell the rounds out as `a?a?a?a?a?a?`'
const LATE_START =
  '`^` after a part that can read a character (e.g. `a?^b`) - slow to compile; it matches only where that part reads ' +
  'nothing, so `a?^b` means `^b`: leave the part out, or write `^a?b` if it was meant to read'

/** Judges the pattern as a whole. The rules above name the usual mistakes; this one knows what any other costs. */
function findTooManySteps(branches: Branches, charsOf: CharsOf): string | null {
  const steps = runSteps(branches, charsOf)
  // SECURITY: asked this way round because a pattern without a useful limit counts `Infinity` or `NaN`.
  if (!(steps <= MAX_REGEX_STEPS)) return TOO_MANY_STEPS
  // Only now, since this writes the pattern out once more, without the limits of the count.
  const compiling = compileSteps(branches, charsOf)
  if (!(steps + compiling <= MAX_REGEX_STEPS)) return compiling > steps ? SLOW_TO_COMPILE : TOO_MANY_STEPS
  // SECURITY: Bun takes each step of such a pattern about 8 times as long as V8, so `(?:a?){6}[a-z]+[a-z]$`, which the
  // count let through, took 1.2 seconds a check there on a value of 2,048 characters. Asked last, so a pattern refused
  // for this alone is one 6.0.0 accepted; see `EMPTY_ROUND_REASON`.
  return steps * stepWeight(branches) <= MAX_REGEX_STEPS ? null : EMPTY_ROUND_REASON
}

/** The steps a pattern may take on a value of {@link MAX_REGEX_INPUT_LENGTH} characters, as {@link countSteps} bounds them. */
function runSteps(branches: Branches, charsOf: CharsOf): number {
  return countSteps(branches, charsOf, MAX_REGEX_INPUT_LENGTH)
}

/** What compiling a pattern costs, in the same steps. Writes the pattern out without the limits of the count. */
function compileSteps(branches: Branches, charsOf: CharsOf): number {
  return LOOKAHEAD_STEPS * countWaysAhead(branches, charsOf)
}

/**
 * The steps `pattern` takes on a value of {@link MAX_REGEX_INPUT_LENGTH} characters with what compiling it costs: the
 * total {@link detectCatastrophicRegex} holds each pattern to {@link MAX_REGEX_STEPS}, for a limit on many patterns
 * together. `Infinity` for a pattern whose steps alone pass the limit, which is not compiled.
 * NOTE: the validators read it, so the limit on one pattern and the limit on a policy's patterns cannot drift.
 */
export function patternSteps(pattern: string): number {
  const branches = parseRegex(pattern)
  const charsOf = charReader(pattern)
  const steps = runSteps(branches, charsOf)
  return steps <= MAX_REGEX_STEPS ? steps + compileSteps(branches, charsOf) : Number.POSITIVE_INFINITY
}

/**
 * Compiled regex for `pattern`, or `null` when it is invalid or refused by {@link detectCatastrophicRegex}.
 * PERF: a hit is re-inserted, so Map order is recency order and eviction is LRU. A refusal is kept beside the cache, so
 * a refused pattern is compiled once. Past {@link REGEX_CACHE_MAX} refusals, a new one is compiled each time it is met.
 * The guard, which takes the slowest patterns tens of milliseconds, keeps its verdict by the text of the pattern, so it
 * judges a pattern once whatever cache asks; see {@link patternVerdicts}.
 * @param pattern - Regex source.
 * @param cache - Per-Engine cache that isolates tenants; defaults to the process-wide `regexCache`.
 */
export function getCachedRegex(pattern: string, cache: Map<string, RegExp> = regexCache): RegExp | null {
  const re = compiledOrRefused(pattern, cache)
  return re === REFUSED ? null : re
}

/** What {@link compiledOrRefused} answers for a pattern that is refused for good. */
const REFUSED: unique symbol = Symbol('@gentleduck/iam:refused-pattern')

/**
 * {@link getCachedRegex}, telling a final refusal ({@link REFUSED}) from one that may not recur (`null`), such as a
 * full stack. A final refusal is a pattern too long to read, one that does not compile, and one the guard refused.
 */
function compiledOrRefused(pattern: string, cache: Map<string, RegExp>): RegExp | typeof REFUSED | null {
  // PERF: only detector-approved patterns are cached, so a hit skips the detector.
  const cached = cache.get(pattern)
  if (cached) {
    cache.delete(pattern)
    cache.set(pattern, cached)
    return cached
  }
  // The guard refuses these before it reads them, so they are neither read here nor kept.
  if (typeof pattern !== 'string' || pattern.length > MAX_REGEX_LENGTH) return REFUSED
  const refused = refusedFor(cache)
  if (refused.has(pattern)) return REFUSED
  let re: RegExp
  try {
    // PERF: before the guard, because V8 and JavaScriptCore only check the syntax here, in microseconds, and compile a
    // pattern when it first runs. The slowest patterns the guard is known to refuse do not compile.
    re = new RegExp(pattern)
  } catch (err) {
    // A pattern that does not compile never will. Anything else, such as a full stack, may pass, so it is not kept.
    return err instanceof SyntaxError ? refuse(refused, pattern) : null
  }
  // SECURITY: the guard judges the pattern before its first run, the run that compiles it.
  if (!detectCatastrophicRegex(pattern).safe) return refuse(refused, pattern)
  try {
    // PERF: V8 runs a pattern in its interpreter, up to 8 times slower, until the pattern has run once, on a value of
    // under 1,000 characters. After this run the first check runs code compiled for it, as the guard counts.
    re.test('')
    if (cache.size >= REGEX_CACHE_MAX) {
      const first = cache.keys().next().value
      if (first !== undefined) cache.delete(first)
    }
    cache.set(pattern, re)
    return re
  } catch {
    return null
  }
}

/**
 * {@link getCachedRegex} for callers outside the package: a new `RegExp` with the source and flags of the cached one.
 * SECURITY: the cached object is the one every check through that cache runs. Handed out, `compile()` rewrote it in
 * place, so a pattern a deny relies on tested another one, which the guard had never judged.
 */
export function copyOfCachedRegex(pattern: string, cache?: Map<string, RegExp>): RegExp | null {
  const re = getCachedRegex(pattern, cache)
  return re === null ? null : new RegExp(re.source, re.flags)
}

/** Keeps `pattern` among the refusals while they are fewer than {@link REGEX_CACHE_MAX}; see {@link refusedPatterns}. */
function refuse(refused: Set<string>, pattern: string): typeof REFUSED {
  if (refused.size < REGEX_CACHE_MAX) refused.add(pattern)
  return REFUSED
}

/**
 * Epoch ms for `before`/`after`: numbers pass through, text goes through {@link dateTextEpoch}, anything else is `NaN`.
 * SECURITY: `NaN` makes the comparison fail closed, and the callers refuse it before.
 */
function toEpoch(v: IamPrimitives.AttributeValue): number {
  if (typeof v === 'number') return v
  if (typeof v === 'string') return dateTextEpoch(v)
  return NaN
}

/**
 * Epoch ms for date text in a form `before` and `after` read, or `NaN`: `YYYY-MM-DD`, which is midnight UTC as
 * ECMAScript reads it, or that and `T` or a space, `HH:mm`, optional `:ss` and a fraction of up to nine digits, and `Z`
 * or an offset as `+hh`, `+hhmm` or `+hh:mm`. The date must be a day of the calendar and the time a time of day.
 * SECURITY: not `Date.parse`. It reads a date and time with no offset in the zone of the server, so a deny on
 * `embargoUntil after now` fired up to fourteen hours early or late by where it ran. It reads text that is no date as
 * one, `'1'` as 2001 and `'2027-02-30'` as 2 March, and V8 and JavaScriptCore read some forms differently. This reads
 * the same instant on every runtime, or nothing.
 * PERF: by character, faster than `Date.parse`, since a check may read a date four times.
 */
export function dateTextEpoch(text: string): number {
  const n = text.length
  if (n < 10 || text.charCodeAt(4) !== DASH || text.charCodeAt(7) !== DASH) return NaN
  const year = digitsAt(text, 0, 4)
  const month = digitsAt(text, 5, 2)
  const day = digitsAt(text, 8, 2)
  if (year < 0 || month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month)) return NaN
  const midnight = daysFromCivil(year, month, day) * DAY_MS
  if (n === 10) return midnight
  const between = text.charCodeAt(10)
  if ((between !== UPPER_T && between !== SPACE) || n < 16 || text.charCodeAt(13) !== COLON) return NaN
  const hour = digitsAt(text, 11, 2)
  const minute = digitsAt(text, 14, 2)
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59) return NaN
  let at = 16
  let second = 0
  let ms = 0
  if (text.charCodeAt(at) === COLON) {
    second = digitsAt(text, at + 1, 2)
    if (second < 0 || second > 59) return NaN
    at += 3
    if (text.charCodeAt(at) === DOT) {
      const first = ++at
      while (at < n && at - first < 9 && digitsAt(text, at, 1) >= 0) at++
      const count = at - first
      if (count === 0) return NaN
      ms = digitsAt(text, first, Math.min(count, 3)) * (count === 1 ? 100 : count === 2 ? 10 : 1)
    }
  }
  // A date and time with no offset is refused; see `dateTextProblem`.
  if (at === n) return NaN
  const sign = text.charCodeAt(at)
  let offset = 0
  if (sign === UPPER_Z) {
    if (at + 1 !== n) return NaN
  } else if (sign === PLUS || sign === DASH) {
    const hours = digitsAt(text, at + 1, 2)
    const rest = n - at - 3
    const minutes =
      rest === 0
        ? 0
        : rest === 2
          ? digitsAt(text, at + 3, 2)
          : rest === 3 && text.charCodeAt(at + 3) === COLON
            ? digitsAt(text, at + 4, 2)
            : -1
    if (hours < 0 || hours > 23 || minutes < 0 || minutes > 59) return NaN
    offset = (sign === DASH ? -1 : 1) * (hours * 60 + minutes)
  } else {
    return NaN
  }
  return midnight + ((hour * 60 + minute - offset) * 60 + second) * 1000 + ms
}

const DASH = 45
const PLUS = 43
const COLON = 58
const DOT = 46
const SPACE = 32
const UPPER_T = 84
const UPPER_Z = 90

/** The number the `count` digits of `text` from `at` write, or `-1` where one is not a digit or not there. */
function digitsAt(text: string, at: number, count: number): number {
  let value = 0
  for (let i = at; i < at + count; i++) {
    const digit = text.charCodeAt(i) - 48
    // `charCodeAt` past the end is `NaN`, which neither test below holds for.
    if (!(digit >= 0 && digit <= 9)) return -1
    value = value * 10 + digit
  }
  return value
}

/** Why date text is one {@link dateTextEpoch} refuses, or `undefined` when it reads it. Only on the way to a refusal. */
export function dateTextProblem(text: string): string | undefined {
  if (Number.isFinite(dateTextEpoch(text))) return undefined
  // A date alone reads, so text that reads once `Z` is added holds a time with no offset.
  if (Number.isFinite(dateTextEpoch(`${text}Z`))) {
    return (
      'is a date and time with no offset, which each server reads in its own time zone; add Z or an offset such as ' +
      '+02:00, or pass epoch ms'
    )
  }
  return 'is text that is not a date; write YYYY-MM-DD, or a date and time with Z or an offset, as 2026-07-04T10:00:00Z'
}

const DAY_MS = 86_400_000

/** Days in `month` (1 to 12) of `year`, by the Gregorian calendar. */
function daysInMonth(year: number, month: number): number {
  if (month === 2) return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0) ? 29 : 28
  return month === 4 || month === 6 || month === 9 || month === 11 ? 30 : 31
}

/** Days from 1970-01-01 to a day of the Gregorian calendar, after Howard Hinnant's `days_from_civil`. */
function daysFromCivil(year: number, month: number, day: number): number {
  const y = month <= 2 ? year - 1 : year
  const era = Math.floor(y / 400)
  const yearOfEra = y - era * 400
  const dayOfYear = Math.floor((153 * (month + (month > 2 ? -3 : 9)) + 2) / 5) + day - 1
  const dayOfEra = yearOfEra * 365 + Math.floor(yearOfEra / 4) - Math.floor(yearOfEra / 100) + dayOfYear
  return era * 146_097 + dayOfEra - 719_468
}

/** Shared `before`/`after` shape: both operands through {@link toEpoch}, fails closed unless both parsed. */
function compareEpoch(
  f: IamPrimitives.AttributeValue,
  v: IamPrimitives.AttributeValue,
  cmp: (a: number, b: number) => boolean,
): boolean {
  const a = toEpoch(f)
  const b = toEpoch(v)
  return Number.isFinite(a) && Number.isFinite(b) && cmp(a, b)
}

/**
 * Up to this many elements in the shorter of two lists, they are compared with `includes`, at most this many steps for
 * each element of the longer one. Beyond it, through a `Set`.
 * PERF: a `Set` per check costs more than it saves on short lists, so ordinary checks build none.
 */
const SET_COMPARE_MIN = 64

/**
 * Whether some scalar in `items` is in `pool`.
 * SECURITY: `includes` once per element costs the product of the two lengths, and a request can carry two long lists. A
 * `Set` compares as `includes` does, so the answer is the same.
 */
function someIn(items: readonly unknown[], pool: readonly unknown[]): boolean {
  if (Math.min(items.length, pool.length) <= SET_COMPARE_MIN) {
    return items.some((item) => iamIsScalar(item) && pool.includes(item))
  }
  const held = new Set(pool)
  return items.some((item) => iamIsScalar(item) && held.has(item))
}

/** Whether every element of `items` is in `pool`, in time that grows with the lists, as {@link someIn}. */
function everyIn(items: readonly unknown[], pool: readonly unknown[]): boolean {
  if (Math.min(items.length, pool.length) <= SET_COMPARE_MIN) return items.every((item) => pool.includes(item))
  const held = new Set(pool)
  return items.every((item) => held.has(item))
}

/** Record mapping every supported operator to its implementation function. */
export const ops: Record<AccessControl.Operator, AccessControl.OpFn> = {
  eq: (f, v) => f === v,
  neq: (f, v) => f !== v,

  gt: (f, v) => typeof f === 'number' && typeof v === 'number' && f > v,
  gte: (f, v) => typeof f === 'number' && typeof v === 'number' && f >= v,
  lt: (f, v) => typeof f === 'number' && typeof v === 'number' && f < v,
  lte: (f, v) => typeof f === 'number' && typeof v === 'number' && f <= v,

  in: (f, v) => {
    if (!Array.isArray(v)) return false
    if (Array.isArray(f)) return someIn(f, v)
    return iamIsScalar(f) && v.includes(f)
  },
  // Exact negation of `in` above - unlike `not_contains`/`contains`, no field state answers `false` on both sides,
  // so `!ops.in` cannot disagree with a hand-written version.
  nin: (f, v) => !ops.in(f, v),

  // SECURITY: array membership only, never substring. A present non-array field satisfies neither operator;
  // an absent field is an empty list, so `not_contains` holds.
  contains: (f, v) => Array.isArray(f) && iamIsScalar(v) && f.includes(v),
  not_contains: (f, v) => {
    if (f === null || f === undefined) return true
    if (!Array.isArray(f)) return false
    return !iamIsScalar(v) || !f.includes(v)
  },

  starts_with: (f, v) => typeof f === 'string' && typeof v === 'string' && f.startsWith(v),
  ends_with: (f, v) => typeof f === 'string' && typeof v === 'string' && f.endsWith(v),

  // NOTE: delegates so the cached and module-global `matches` paths cannot drift apart.
  matches: (f, v) => evalMatchesOp(f, v),

  exists: (f) => f !== null && f !== undefined,
  not_exists: (f) => f === null || f === undefined,

  subset_of: (f, v) => {
    if (!Array.isArray(f) || !Array.isArray(v)) return false
    return everyIn(f, v)
  },
  // `f ⊇ v` is exactly `v ⊆ f`; delegates so the two cannot drift, as `matches` does below.
  superset_of: (f, v) => ops.subset_of(v, f),

  // Pair with `$environment.now` for "still in the future" / "already past".
  after: (f, v) => compareEpoch(f, v, (a, b) => a > b),
  before: (f, v) => compareEpoch(f, v, (a, b) => a < b),
}

/**
 * Whether `value` names one of {@link ops}.
 * SECURITY: own keys only, as `resolve` does per path segment: `constructor` and `toString` are inherited functions that
 * answered truthy and fired the rule. Text only, since as a property name the list `['matches']` reads as `matches`,
 * while each check that compares it with a name lets it by.
 */
export function isOperator(value: unknown): value is AccessControl.Operator {
  return typeof value === 'string' && Object.hasOwn(ops, value)
}

/** How a value reads in an error message: `a list`, `a Date`, `an object`, or `a` and its `typeof`. */
function kindOf(v: unknown): string {
  if (Array.isArray(v)) return 'a list'
  if (v instanceof Date) return 'a Date'
  return typeof v === 'object' ? 'an object' : `a ${typeof v}`
}

/**
 * Why `operator` cannot compare the present field `f` with the operand `v`, or `undefined` when it can. `eq` and
 * `neq` need a scalar of the operand's type, except against a literal `null`, which tests whether the field is there.
 * `in` and `nin` need a list, or a scalar of a type the list holds.
 * SECURITY: a number that is `NaN` is refused by every operator that compares it, in a list too. It equals nothing, so
 * a deny on `dayOfWeek in [0, 6]` was skipped for the `NaN` an Invalid Date gives. A list field that `in`, `nin`,
 * `subset_of` or `superset_of` compares may not hold text longer than {@link MAX_LIST_TEXT_LENGTH}.
 */
function fieldProblem(
  operator: AccessControl.Operator,
  f: IamPrimitives.AttributeValue,
  v: IamPrimitives.AttributeValue,
): string | undefined {
  switch (operator) {
    case 'eq':
    case 'neq':
      if (v === null) return undefined
      if (!iamIsScalar(f)) return `is ${kindOf(f)}, not a scalar`
      if (typeof f !== typeof v) return `is ${kindOf(f)} and the operand ${kindOf(v)}`
      return Number.isNaN(f) ? 'is NaN' : undefined
    case 'gt':
    case 'gte':
    case 'lt':
    case 'lte':
      return typeof f === 'number' ? unreadable(operator, f) : `is ${kindOf(f)}, not a number`
    case 'starts_with':
    case 'ends_with':
    case 'matches':
      return typeof f === 'string' ? undefined : `is ${kindOf(f)}, not a string`
    case 'contains':
    case 'not_contains': {
      if (!Array.isArray(f)) return `is ${kindOf(f)}, not a list`
      const bits = typeBits(f)
      if ((bits & NAN_BIT) !== 0) return 'is a list that holds NaN'
      return disjoint(bits, typeBit(v)) ? `is a list without ${kindOf(v)}` : undefined
    }
    case 'subset_of':
    case 'superset_of': {
      if (!Array.isArray(f)) return `is ${kindOf(f)}, not a list`
      const bits = typeBits(f)
      return (
        listProblem(f, bits) ??
        (Array.isArray(v) && disjoint(bits, typeBits(v)) ? 'is a list of other types than the operand' : undefined)
      )
    }
    case 'in':
    case 'nin': {
      if (!Array.isArray(v)) return undefined
      if (Array.isArray(f)) {
        const bits = typeBits(f)
        return (
          listProblem(f, bits) ??
          (disjoint(bits, typeBits(v)) ? 'is a list of other types than the operand' : undefined)
        )
      }
      if (!iamIsScalar(f)) return `is ${kindOf(f)}, not a scalar or a list`
      if (Number.isNaN(f)) return 'is NaN'
      return disjoint(typeBit(f), typeBits(v)) ? `is ${kindOf(f)} and the list holds none` : undefined
    }
    case 'before':
    case 'after':
      return unreadable(operator, f)
    default:
      return undefined
  }
}

/**
 * Why a value its operator takes still compares as nothing, or `undefined`. Both sides of a comparison go through it.
 * SECURITY: such a value answers `false`, which would skip a deny.
 */
function unreadable(operator: AccessControl.Operator, v: IamPrimitives.AttributeValue): string | undefined {
  switch (operator) {
    case 'gt':
    case 'gte':
    case 'lt':
    case 'lte':
      // NOTE: `NaN` is neither more nor less than anything.
      return Number.isNaN(v) ? 'is NaN' : undefined
    case 'before':
    case 'after':
      if (Number.isFinite(toEpoch(v))) return undefined
      if (typeof v === 'number') return 'is not a finite number'
      return typeof v === 'string'
        ? (dateTextProblem(v) ?? 'is text that is not a date')
        : `is ${kindOf(v)}, not a number or a date string`
    default:
      return undefined
  }
}

/**
 * Why a value a `$`-reference brought cannot be compared, or `undefined`: what {@link unreadable} refuses, `''` as
 * the operand of `starts_with` or `ends_with`, and a list that holds text longer than {@link MAX_LIST_TEXT_LENGTH}.
 * SECURITY: every text starts and ends with `''`, so a prefix read from the request that came back empty, as a
 * `homePrefix` column with a `''` default gives, matched every path. A literal `''` is the author's and still does, and
 * `eq` and `in` compare a `''` a reference brings as the value it is.
 */
function referenceProblem(operator: AccessControl.Operator, v: IamPrimitives.AttributeValue): string | undefined {
  if (v === '' && (operator === 'starts_with' || operator === 'ends_with')) {
    return 'is empty text, which every text starts and ends with'
  }
  // Only a list operand gets here as a list: each operator that takes one is a set operator.
  if (Array.isArray(v)) {
    const long = v.findIndex(isLongText)
    if (long !== -1) return longTextProblem(v, long)
  }
  return unreadable(operator, v)
}

/**
 * One bit for each scalar type, so that the types two sides hold compare without allocating. `null` has none. A number
 * that is `NaN` adds {@link NAN_BIT}, and text longer than {@link MAX_LIST_TEXT_LENGTH} adds {@link LONG_TEXT_BIT}, which
 * no type shares, so that {@link disjoint} reads past them.
 */
function typeBit(v: unknown): number {
  if (typeof v === 'string') return v.length > MAX_LIST_TEXT_LENGTH ? 1 | LONG_TEXT_BIT : 1
  if (typeof v === 'number') return Number.isNaN(v) ? 2 | NAN_BIT : 2
  return typeof v === 'boolean' ? 4 : 0
}

/** What {@link typeBit} adds for a number that is `NaN`. */
const NAN_BIT = 8

/** What {@link typeBit} adds for text longer than {@link MAX_LIST_TEXT_LENGTH}. */
const LONG_TEXT_BIT = 16

/** Why a list field a set operator compares cannot be compared, or `undefined`. `bits` are its {@link typeBits}. */
function listProblem(list: readonly unknown[], bits: number): string | undefined {
  if ((bits & NAN_BIT) !== 0) return 'is a list that holds NaN'
  return (bits & LONG_TEXT_BIT) === 0 ? undefined : longTextProblem(list, list.findIndex(isLongText))
}

/** The {@link typeBit}s of every element of a list. */
function typeBits(list: readonly unknown[]): number {
  let bits = 0
  for (let i = 0; i < list.length; i++) bits |= typeBit(list[i])
  return bits
}

/** Whether two sides that each hold a value of some type hold none of the same type, so no element can match. */
function disjoint(a: number, b: number): boolean {
  return a !== 0 && b !== 0 && (a & b) === 0
}

/** Maximum nesting depth for condition groups to prevent stack overflow. */
export const MAX_CONDITION_DEPTH = 10

/**
 * Whether `node` holds `key` as the engine reads a node's kind: own or inherited, and not `undefined`.
 * A key that holds `undefined` holds no restriction, as `{ all: [isOwner], any: opts.any }` gives one when `opts.any` is
 * not set, and a class that declares every field of a node, as a class-transformer DTO does, gives them all. Counted,
 * such a key made a second group key, or `field` on a group, and the rule was refused.
 */
export function definesKey(node: object, key: string): boolean {
  return key in node && Reflect.get(node, key) !== undefined
}

/**
 * Whether `node` is read as a leaf: it defines `field`, or names `field` and defines no group key.
 * SECURITY: a leaf whose `field` holds `undefined` is still a leaf, and `evalCondition` refuses it. Read as a group, a
 * leaf whose keys sit behind getters held no key of its own, was the empty group, and was true for every request. A
 * group that also declares `field`, as one DTO class for every node does, is read by the group key it defines.
 */
export function readsAsLeaf(node: object): boolean {
  if (definesKey(node, 'field')) return true
  return 'field' in node && !definesKey(node, 'all') && !definesKey(node, 'any') && !definesKey(node, 'none')
}

/**
 * Whether `group`, which has no group key, holds nothing, so it means no conditions: no key of its own, and no key a
 * leaf is read by, own or inherited.
 * SECURITY: a leaf whose keys sit behind getters of its class holds no key of its own. Read as `{}`, as a rule's whole
 * `conditions` it held for every request, where a plain leaf there is refused.
 * PERF: the `in` tests run only for a group with no key of its own.
 */
export function holdsNothing(group: object): boolean {
  return Object.keys(group).length === 0 && !('field' in group) && !('operator' in group) && !('value' in group)
}

/** Whether `item` is a leaf {@link AccessControl.ICondition} rather than an {@link AccessControl.IConditionGroup}. */
export function isCondition(
  item: AccessControl.ICondition | AccessControl.IConditionGroup,
): item is AccessControl.ICondition {
  return readsAsLeaf(item)
}

/** The keys a condition group is read by. */
type GroupKey = 'all' | 'any' | 'none'

const GROUP_KEYS: readonly GroupKey[] = ['all', 'any', 'none']

/** Whether `node` holds `key` the way `checkKnownKeys` counts one: as its own, enumerable, and not `undefined`. */
function holdsOwn(node: object, key: string): boolean {
  return Object.prototype.propertyIsEnumerable.call(node, key) && Reflect.get(node, key) !== undefined
}

/**
 * The one key a condition group is read by, `''` when it has none of the three, or `null` when the validators refuse its
 * keys: more than one of `all`, `any` and `none`, or another key beside its one. Counts as `validateConditionGroup`
 * does: a group key through {@link definesKey}, and any other key only when {@link holdsOwn} holds it. A group whose
 * keys all hold `undefined` is read by the first of them, so its missing list is refused as one.
 * SECURITY: read by its first key, a group passes over the others, and any restriction written in them.
 * PERF: allocates nothing, since it runs for every group of every check.
 */
export function groupKeyOf(group: object): GroupKey | '' | null {
  const all = definesKey(group, 'all')
  const any = definesKey(group, 'any')
  const none = definesKey(group, 'none')
  if ((all && (any || none)) || (any && none)) return null
  const key = all ? 'all' : any ? 'any' : none ? 'none' : namedGroupKeyOf(group)
  // As the validator, which looks for other keys only on an object that is not an array.
  if (key === '' || Array.isArray(group)) return key
  for (const name in group) {
    if (name !== key && holdsOwn(group, name)) return null
  }
  return key
}

/**
 * Throws `IAM_CONDITION_GROUP_INVALID` for a list item that is neither a condition nor a group: `null`, `undefined`, a
 * hole or a primitive. Check `item === null || typeof item !== 'object'` before calling, as {@link isCondition} cannot.
 * SECURITY: `isCondition` reads an item with `in`, which throws a bare `TypeError` on one, and `every` and `some` pass
 * over a hole, so `{ none: [ , ] }` read as true. Indeterminate, with the code a non-object group gets.
 */
export function refuseConditionItem(item: unknown): never {
  throwIamError('IAM_CONDITION_GROUP_INVALID', {
    reason: 'unknown-keys',
    detail: `condition item is not an object (saw ${item === null ? 'null' : typeof item})`,
  })
}

/** The first group key `group` names at all, holding `undefined` or not, or `''`. */
function namedGroupKeyOf(group: object): GroupKey | '' {
  return 'all' in group ? 'all' : 'any' in group ? 'any' : 'none' in group ? 'none' : ''
}

/** Throws `IAM_CONDITION_GROUP_INVALID` for a group {@link groupKeyOf} refuses, naming the keys it found. */
export function refuseGroupKeys(group: object): never {
  const present = GROUP_KEYS.filter((key) => definesKey(group, key))
  if (present.length > 1) {
    throwIamError('IAM_CONDITION_GROUP_INVALID', {
      reason: 'several-keys',
      detail: `condition group has ${present.join(' and ')}; exactly one of "all", "any" or "none" is read`,
    })
  }
  const own = present[0] ?? namedGroupKeyOf(group)
  const others = Object.keys(group).filter((name) => name !== own && holdsOwn(group, name))
  throwIamError('IAM_CONDITION_GROUP_INVALID', {
    reason: 'unknown-keys',
    detail: `condition group has ${own} and also ${others.join(', ')}, which nothing reads`,
  })
}

/**
 * Whether a leaf carries a key besides `field`, `operator` and `value`, seen as `validateConditionItem` sees one:
 * through {@link holdsOwn}, so a key holding `undefined`, an inherited key and a symbol key are none. {@link evalCondition}
 * refuses such a leaf.
 * SECURITY: a leaf is read by those three alone, so whatever else it carries would be passed over, and a restriction
 * with it: a group beside them, or a misspelled one such as `nnone`.
 */
export function leafHasForeignKey(cond: object): boolean {
  // NOTE: a caller of the exported `evalCondition` can hand it anything. A primitive is no leaf, and is left to the coded
  // refusals below to name.
  if (typeof cond !== 'object' || cond === null) return false
  // PERF: `for...in` takes no allocation, and on a leaf it meets three keys.
  for (const key in cond) {
    if (key !== 'field' && key !== 'operator' && key !== 'value' && holdsOwn(cond, key)) return true
  }
  return false
}

/**
 * Throws `IAM_CONDITION_GROUP_INVALID` for a leaf {@link leafHasForeignKey} refuses, naming the keys it carries:
 * `leaf-and-group` when one of them is `all`, `any` or `none`, `unknown-keys` otherwise.
 */
function refuseLeafWithForeignKey(cond: AccessControl.ICondition): never {
  const groups = GROUP_KEYS.filter((key) => holdsOwn(cond, key))
  if (groups.length > 0) {
    throwIamError('IAM_CONDITION_GROUP_INVALID', {
      reason: 'leaf-and-group',
      detail: `condition on ${toErrorText(cond.field)} also has ${groups.join(' and ')}; an item is a condition or a group, not both`,
    })
  }
  const others = Object.keys(cond).filter((key) => !CONDITION_KEYS.has(key) && holdsOwn(cond, key))
  throwIamError('IAM_CONDITION_GROUP_INVALID', {
    reason: 'unknown-keys',
    detail: `condition on ${toErrorText(cond.field)} also has ${others.map(toErrorText).join(', ')}, which nothing reads`,
  })
}

/** The keys a leaf is read by; {@link leafHasForeignKey} refuses any other. */
const CONDITION_KEYS: ReadonlySet<string> = new Set(['field', 'operator', 'value'])

/**
 * Resolves a `$`-prefixed reference (e.g. `$subject.id`) against the request; other values pass through unchanged. A
 * reference whose path has an empty segment, such as `$resource.attributes.tenant.`, resolves to nothing.
 * SECURITY: such a path reads a field named `''`, which the request supplies. What `rolesToPolicy` tests below a scope
 * that starts with `$` is that scope and a `.`, and a copy that lost its mark ({@link LITERAL_VALUE}) reads it as a path:
 * it compared the request's scope with a value the request chose. No policy needs a field named `''`, so the condition
 * is Indeterminate instead.
 */
export function resolveValue(
  req: IamRequest.IAccessRequest,
  value: IamPrimitives.AttributeValue,
  caches?: { path?: Map<string, string[] | null> },
): IamPrimitives.AttributeValue {
  return typeof value === 'string' && value.startsWith('$') ? referenced(req, value, caches) : value
}

/** What the `$`-reference `value` names in the request; see {@link resolveValue}. */
function referenced(
  req: IamRequest.IAccessRequest,
  value: string,
  caches: { path?: Map<string, string[] | null> } | undefined,
): IamPrimitives.AttributeValue {
  // A leading `.` leaves the root empty, which `resolve` refuses already.
  if (value.endsWith('.') || value.includes('..')) return null
  return resolve(req, value.slice(1), caches)
}

/**
 * Whether `value` is a `$`-reference resolved from the request.
 * SECURITY: `matches` refuses these, since a request-controlled pattern is a ReDoS primitive.
 */
export function isUserSourcedValue(value: IamPrimitives.AttributeValue): boolean {
  return typeof value === 'string' && value.startsWith('$')
}

/**
 * Marks a condition whose `value` is compared as it is written, even when it starts with `$`. Only the package sets it,
 * on a condition it builds from text that is no reference, such as the scope a role declares.
 * SECURITY: a symbol, so no stored row or request body can carry it. A copy made through JSON or `structuredClone`
 * drops it and reads the value as a reference again. The package marks only the test for what is below a scope, whose
 * value ends with `.`, so such a copy names an empty segment, which {@link resolveValue} resolves to nothing, and the
 * condition is Indeterminate.
 * NOTE: `Symbol.for`, so every copy of the package in one process reads the mark: its ESM and CJS builds, or two
 * versions. With a symbol of its own each copy read another's policy as a path, and denied below a `$` scope.
 */
const LITERAL_VALUE: unique symbol = Symbol.for('@gentleduck/iam:literal-value')

/** A condition that compares `field` with `value` as it is written; see {@link LITERAL_VALUE}. */
export function literalCondition(
  field: string,
  operator: AccessControl.Operator,
  value: string,
): AccessControl.ICondition {
  const condition = { field, operator, value, [LITERAL_VALUE]: true }
  return condition
}

/**
 * What `cond` compares its field with: {@link resolveValue} of its `value`, or the value as it is written for a
 * condition {@link literalCondition} made.
 * PERF: runs on every leaf a check meets. The value is tested once, and the mark is read only for a value that starts
 * with `$`.
 */
export function operandOf(
  req: IamRequest.IAccessRequest,
  cond: AccessControl.ICondition,
  caches?: { path?: Map<string, string[] | null> },
): IamPrimitives.AttributeValue {
  const value = cond.value
  if (typeof value !== 'string' || !value.startsWith('$')) return value ?? null
  return (cond as Marked)[LITERAL_VALUE] === true ? value : referenced(req, value, caches)
}

/** A condition as {@link literalCondition} may have marked it. */
type Marked = AccessControl.ICondition & { readonly [LITERAL_VALUE]?: true }

/**
 * Evaluates one flat condition against the request.
 * SECURITY: throws instead of returning `false` when the condition cannot be answered (Indeterminate).
 */
export function evalCondition(
  req: IamRequest.IAccessRequest,
  cond: AccessControl.ICondition,
  caches?: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> },
): boolean {
  // SECURITY: the shape before what it holds. The validators refuse a leaf with any other key too.
  if (leafHasForeignKey(cond)) refuseLeafWithForeignKey(cond)
  // SECURITY: next, since every check below goes by the operator's name. Unknown is Indeterminate; `false` would
  // retire a deny rule.
  if (!isOperator(cond.operator)) {
    throwIamError('IAM_CONDITION_OPERATOR_UNKNOWN', { operator: toErrorText(cond.operator), field: cond.field })
  }
  // SECURITY: a `$`-reference pattern is never compiled (ReDoS). Throw rather than return `false`,
  // which would retire a deny rule, or grant inside a `none`.
  if (cond.operator === 'matches' && isUserSourcedValue(cond.value ?? null)) {
    throwIamError('IAM_CONDITION_USER_SOURCED_PATTERN', { field: cond.field, value: String(cond.value) })
  }
  const held = resolveHeld(req, cond.field, caches)
  // SECURITY: a field with an empty segment read a key named '', which the request supplies, so the request steered the
  // condition: `deny if resource.attributes.tenant. neq 'acme'` let `{ tenant: { '': 'acme' } }` through. It reads
  // nothing now, as a `$` reference with one does, and is Indeterminate for every operator, as an absent field would
  // give every request the answer of a typo.
  // PERF: tested only for a field that holds nothing.
  if (held === null && hasEmptySegment(cond.field)) {
    throwIamError('IAM_CONDITION_OPERAND_TYPE', {
      field: cond.field,
      operator: cond.operator,
      detail: 'the field has an empty segment, so it reads nothing',
    })
  }
  const fieldVal = iamIsAttributeValue(held) ? held : null
  const condVal = operandOf(req, cond, caches)
  // SECURITY: wrong-typed operands are Indeterminate, checked before every operator (`matches` included):
  // seeded or migrated rows skip the validator, and a `$`-reference only has a type once resolved.
  if (!VALUELESS_OPERATORS.has(cond.operator)) {
    if (cond.value === undefined) {
      throwIamError('IAM_CONDITION_OPERAND_TYPE', {
        field: cond.field,
        operator: cond.operator,
        detail: 'requires a "value" and the key is absent',
      })
    }
    // PERF: asked once, as every check below that reads it runs on every check.
    const fromRequest = isUserSourcedValue(cond.value)
    // SECURITY: a `$`-reference that resolved to `null` would let `eq` compare `null === null` and allow.
    // A literal `value: null` is an explicit null test and still works.
    if (fromRequest && condVal === null) {
      throwIamError('IAM_CONDITION_OPERAND_TYPE', {
        field: cond.field,
        operator: cond.operator,
        detail: `operand reference ${JSON.stringify(cond.value)} resolved to nothing`,
      })
    }
    // SECURITY: a `null` in a list the reference brings is no more the author's than a `null` the reference is. The app
    // put it there for "none", as Postgres `array_agg` over a LEFT JOIN with no rows gives `{NULL}`, and `in` then
    // matched every request that lacks the field. A literal list keeps its `null`.
    if (fromRequest && Array.isArray(condVal) && condVal.includes(null)) {
      throwIamError('IAM_CONDITION_OPERAND_TYPE', {
        field: cond.field,
        operator: cond.operator,
        detail: `operand reference ${JSON.stringify(cond.value)} resolved to a list that holds null`,
      })
    }
    const expected = OPERAND_TYPES.get(cond.operator)
    if (expected !== undefined && !operandHasType(expected, condVal)) {
      throwIamError('IAM_CONDITION_OPERAND_TYPE', {
        field: cond.field,
        operator: cond.operator,
        detail: `expects ${OPERAND_WANTED[expected]}; ${fromRequest ? `operand reference ${JSON.stringify(cond.value)}` : 'the operand'} ${operandProblem(expected, condVal) ?? 'is refused'}`,
      })
    }
    // SECURITY: an operand read from the request must compare as well as a field must. `deny if environment.now after
    // $resource.attributes.expiresAt` answered `false` for an `expiresAt` of `''`.
    const unread = fromRequest ? referenceProblem(cond.operator, condVal) : undefined
    if (unread !== undefined) {
      throwIamError('IAM_CONDITION_OPERAND_TYPE', {
        field: cond.field,
        operator: cond.operator,
        detail: `operand reference ${JSON.stringify(cond.value)} ${unread}`,
      })
    }
  }
  // SECURITY: a present field the operator cannot compare is Indeterminate too. `false` retired a deny rule whose field
  // arrives as another type, such as a Postgres `numeric` read as text or a MySQL boolean read as `1`. An absent field
  // still answers as the table on the conditions page says.
  if (held !== null) {
    // A value outside the attribute contract, such as a `Date`, is there: a presence test says so, and nothing else
    // can compare it.
    if (fieldVal === null) {
      if (cond.operator === 'exists' || cond.operator === 'not_exists') return cond.operator === 'exists'
      if ((cond.operator === 'eq' || cond.operator === 'neq') && condVal === null) return cond.operator === 'neq'
    }
    const problem =
      fieldVal === null
        ? `is ${kindOf(held)}, which a condition can only test for being there${held instanceof Date ? '; pass getTime() or toISOString()' : ''}`
        : fieldProblem(cond.operator, fieldVal, condVal)
    if (problem !== undefined) {
      throwIamError('IAM_CONDITION_OPERAND_TYPE', {
        field: cond.field,
        operator: cond.operator,
        detail: `the field ${problem}`,
      })
    }
  }
  if (cond.operator === 'matches') return evalMatchesOp(fieldVal, condVal, caches?.regex, cond.field, cond)
  return ops[cond.operator](fieldVal, condVal)
}

/**
 * What {@link leafPatterns} holds for a leaf and one cache: its pattern, the cache that answered for it and the
 * {@link regexGeneration} it answered in, the compiled pattern or `null` for a final refusal, and what the leaf holds
 * for the other caches that have read it.
 */
interface ILeafPattern {
  readonly pattern: string
  readonly cache: Map<string, RegExp>
  readonly generation: number
  readonly re: RegExp | null
  readonly other: ILeafPattern | undefined
}

/**
 * Most caches a leaf keeps its pattern for at once. One more pushes out the one kept longest ago.
 * NOTE: one for each engine over the same policy objects, and one for `explain()`, `iamEvaluate` and the other callers
 * that pass no cache.
 */
const LEAF_CACHES_MAX = 4

/**
 * The compiled pattern of each `matches` leaf a check has met, or `null` where it was refused, for each cache that read
 * it.
 * PERF: a check meets a policy's patterns in the same order every time. With more distinct patterns than the LRU
 * holds, each was pushed out just before it came round again, so every check compiled and judged every one: 1,000
 * rules took 63 ms to 1.4 s a check. A stored policy is read as the same objects check after check, so its leaves keep
 * their patterns here and the LRU is asked once a leaf. A refused pattern is kept the same way, past the refusals the
 * cache keeps. Kept for each cache: kept for one, two engines over the same rows, or checks and `explain()` between
 * them, took the leaf from each other, and each turn compiled every pattern again. The cache a check uses is looked
 * for first, so one engine on its own reads one entry, as before.
 * SECURITY: held by the leaf, so it holds no more than the policies the caller holds and goes with them. A pattern is
 * never read from the request. A leaf is asked again when its pattern changed, so no cache answers for another's, and
 * after {@link clearRegexCache}. A refusal that may not recur, such as a full stack, is not kept: the check that met it
 * is refused, and the next one asks again.
 */
const leafPatterns = new WeakMap<object, ILeafPattern>()

/** {@link getCachedRegex} for the pattern of `leaf`, asked once for each leaf and cache; see {@link leafPatterns}. */
function regexOfLeaf(leaf: object, pattern: string, cache: Map<string, RegExp>): RegExp | null {
  const first = leafPatterns.get(leaf)
  // PERF: allocates nothing: the first entry is the cache's own unless several caches read this leaf.
  for (let held = first; held !== undefined; held = held.other) {
    if (held.cache !== cache) continue
    if (held.pattern === pattern && held.generation === regexGeneration) return held.re
    break
  }
  const re = compiledOrRefused(pattern, cache)
  if (re === null) return null
  const other = othersThan(first, cache, LEAF_CACHES_MAX - 1)
  leafPatterns.set(leaf, { cache, generation: regexGeneration, other, pattern, re: re === REFUSED ? null : re })
  return re === REFUSED ? null : re
}

/** The entries from `held` on that belong to another cache than `cache`, at most `room` of them, in their order. */
function othersThan(
  held: ILeafPattern | undefined,
  cache: Map<string, RegExp>,
  room: number,
): ILeafPattern | undefined {
  if (held === undefined || room === 0) return undefined
  if (held.cache === cache) return othersThan(held.other, cache, room)
  return { ...held, other: othersThan(held.other, cache, room - 1) }
}

/**
 * The `matches` operator with an optional per-Engine regex cache; `ops.matches` uses the process-wide one.
 * SECURITY: the pattern is judged before the field is read, so a pattern the guard refuses, or one that does not
 * compile, is Indeterminate on every request. Judged after, it answered `false` for a field that was missing, so a
 * `none` that held it let a subject without the field in, and the broken row was not reported.
 * @param leaf - The condition it answers for, which keeps its compiled pattern; see {@link leafPatterns}.
 */
export function evalMatchesOp(
  f: IamPrimitives.AttributeValue,
  v: IamPrimitives.AttributeValue,
  cache?: Map<string, RegExp>,
  field = '<unknown>',
  leaf?: object,
): boolean {
  if (typeof v !== 'string') return false
  if (v.length > MAX_REGEX_LENGTH) {
    throwIamError('IAM_CONDITION_PATTERN_REFUSED', {
      field,
      reason: 'too-long',
      detail: `is ${v.length} characters (> ${MAX_REGEX_LENGTH})`,
    })
  }
  const re = leaf === undefined ? getCachedRegex(v, cache ?? regexCache) : regexOfLeaf(leaf, v, cache ?? regexCache)
  // SECURITY: a refused pattern is Indeterminate, like an oversized input; `false` would retire deny rules.
  if (!re) {
    throwIamError('IAM_CONDITION_PATTERN_REFUSED', {
      field,
      reason: 'uncompilable',
      detail: 'was refused by the catastrophic-backtracking detector or is not a valid regular expression',
    })
  }
  if (typeof f !== 'string') return false
  if (f.length > MAX_REGEX_INPUT_LENGTH) {
    throwIamError('IAM_CONDITION_REGEX_INPUT_TOO_LARGE', { field, length: f.length })
  }
  return re.test(f)
}
