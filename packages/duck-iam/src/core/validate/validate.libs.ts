import { iamNormalizeIp } from '../../shared/ip'
import {
  detectCatastrophicRegex,
  EMPTY_ROUND_REASON,
  MAX_CONDITION_DEPTH,
  MAX_REGEX_INPUT_LENGTH,
  MAX_REGEX_LENGTH,
  MAX_REGEX_STEPS,
  MISREAD_MODIFIER_REASON,
  OPERAND_TYPES,
  OPERAND_WANTED,
  operandHasType,
  operandProblem,
  VALUELESS_OPERATORS,
} from '../conditions/conditions.libs'
import { charReader } from '../conditions/regex/regex.chars'
import { parseRegex } from '../conditions/regex/regex.parse'
import { countSteps, countWaysAhead, LOOKAHEAD_STEPS } from '../conditions/regex/regex.steps'
import { toErrorText } from '../errors/normalize'
import type { AccessControl } from '../types'

// Re-exported public surface. The heuristic lives beside `getCachedRegex` so validation and evaluation refuse the
// same patterns.
export {
  detectCatastrophicRegex,
  MAX_BOUNDED_QUANTIFIER,
  MAX_UNBOUNDED_QUANTIFIERS,
} from '../conditions/conditions.libs'

import { ALLOWED_ROOTS, BLOCKED_SEGMENTS, hasEmptySegment } from '../resolve/resolve'
import type { IamValidate } from './validate.types'

export function isPlainObjectLike(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

/**
 * Field paths longer than this are refused.
 * PERF: the resolver splits on dots, so a huge field costs O(length) on every evaluation.
 */
export const MAX_FIELD_LENGTH = 256

/** Max allowed length for a string `value` on a condition. */
export const MAX_CONDITION_VALUE_LENGTH = 1024
/**
 * Every {@link AccessControl.CombiningAlgorithm}, in one place; `satisfies` catches drift against the type.
 * The JSON schema's `algorithm` enum is derived from this array, so the two can't desync.
 */
export const COMBINING_ALGORITHMS = [
  'deny-overrides',
  'allow-overrides',
  'first-match',
  'highest-priority',
] as const satisfies readonly AccessControl.CombiningAlgorithm[]

/** Valid combining algorithm names. */
export const VALID_ALGORITHMS: ReadonlySet<string> = new Set(COMBINING_ALGORITHMS)

/**
 * True when `value` contains an ASCII control character.
 * SECURITY: rejected, not stripped: it is invisible in a UI, and rewriting a name changes which rules match.
 */
export function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code < 0x20 || code === 0x7f) return true
  }
  return false
}

/** Valid rule effect values. */
export const VALID_EFFECTS: ReadonlySet<string> = new Set(['allow', 'deny'])

/**
 * Validate-time policy size caps.
 * PERF: `indexPolicy()` builds an `actions x resources` cartesian per rule. These caps bound one policy, and what the
 * index of all of them holds counts against `IAM_MAX_TABLE_PAIRS`.
 */
export const POLICY_LIMITS = {
  rulesPerPolicy: 1_000,
  actionsPerRule: 100,
  resourcesPerRule: 100,
  /** Worst-case cartesian product per rule. */
  cartesianPerRule: 1_000,
  /**
   * Most literal `matches` patterns one policy or role may hold, as the engine's regex cache keeps 256.
   * PERF: the validator screens each pattern it meets, which takes up to a millisecond, on every save and on every
   * read of an adapter that parses its rows. Past this many it refuses the policy or role and screens no more, but for
   * a stored row, which is still read and has every pattern screened.
   */
  matchesPerPolicy: 256,
} as const

/** Whole-path shorthands accepted alongside the dotted roots. */
const RESOLVABLE_SHORTHANDS = new Set(['action', 'scope'])

/**
 * True when `path` would resolve to a real attribute at evaluation time.
 * NOTE: shares {@link ALLOWED_ROOTS} and {@link BLOCKED_SEGMENTS} with the resolver, so blocked segments are flagged.
 * An empty segment is too: a `$` reference with one reads no field (see `resolveValue`), and a field reads it as a key
 * named '', which is all but always a typo.
 *
 * @returns `true` when the path has a known root, and no blocked or empty segment.
 */
export function isResolvablePath(path: string): boolean {
  if (RESOLVABLE_SHORTHANDS.has(path)) return true
  if (path.endsWith('.') || path.includes('..')) return false
  const segments = path.split('.')
  const root = segments[0]
  if (!root || !ALLOWED_ROOTS.has(root)) return false
  return !segments.some((segment) => BLOCKED_SEGMENTS.has(segment))
}

/**
 * Every {@link AccessControl.Operator}, in one place; `satisfies` catches drift against the type at compile time.
 * The JSON schema's `operator` enum is derived from this array, so the two can't desync.
 */
export const CONDITION_OPERATORS = [
  'eq',
  'neq',
  'gt',
  'gte',
  'lt',
  'lte',
  'in',
  'nin',
  'contains',
  'not_contains',
  'starts_with',
  'ends_with',
  'matches',
  'exists',
  'not_exists',
  'subset_of',
  'superset_of',
  'before',
  'after',
] as const satisfies readonly AccessControl.Operator[]

/** Set of valid condition operator names supported by the condition evaluator. */
export const VALID_OPERATORS: ReadonlySet<string> = new Set(CONDITION_OPERATORS)

function isCompilableRegex(pattern: string): boolean {
  try {
    new RegExp(pattern)
    return true
  } catch {
    return false
  }
}

/**
 * Push `UNKNOWN_FIELD` for keys outside `allowed`, matching `POLICY_JSON_SCHEMA`'s `additionalProperties: false`.
 * SECURITY: a misspelled `targets` / `conditions` / `value` is a restriction never applied. Skips `undefined` keys.
 */
export function checkKnownKeys(
  obj: object,
  allowed: ReadonlySet<string>,
  path: string,
  issues: IamValidate.IIssue[],
): void {
  for (const [key, value] of Object.entries(obj)) {
    if (value === undefined || allowed.has(key)) continue
    issues.push({
      type: 'error',
      code: 'UNKNOWN_FIELD',
      message: `Unknown field "${key}"; the policy schema forbids additional properties here`,
      path: path ? `${path}.${key}` : key,
    })
  }
}

/** Keys `POLICY_JSON_SCHEMA` declares on a policy. */
export const POLICY_KEYS: ReadonlySet<string> = new Set([
  'id',
  'name',
  'description',
  'version',
  'algorithm',
  'rules',
  'targets',
])

/** Keys `POLICY_JSON_SCHEMA` declares on `policy.targets`. */
export const TARGET_KEYS: ReadonlySet<string> = new Set(['actions', 'resources', 'roles'])

/** Keys `POLICY_JSON_SCHEMA` declares on a rule. */
const RULE_KEYS: ReadonlySet<string> = new Set([
  'id',
  'effect',
  'description',
  'priority',
  'actions',
  'resources',
  'conditions',
  'metadata',
])

/**
 * What a `null` in the operand does to a condition whose field reads `null` on every request, to add to its warning,
 * or `''` when the operand holds none.
 * SECURITY: `eq null` and `in` on a list that holds `null` are then true for every request, and `neq` and `nin` false,
 * so an allow written so lets everyone in. Without this the warning reads as a condition that never holds.
 */
function nullOperandNote(operator: unknown, value: unknown): string {
  const holdsNull = value === null || (Array.isArray(value) && value.includes(null))
  if (!holdsNull || typeof operator !== 'string' || !['eq', 'in', 'neq', 'nin'].includes(operator)) return ''
  const always = operator === 'eq' || operator === 'in'
  return `; its operand holds null, so "${operator}" is ${always ? 'true' : 'false'} for every request`
}

/**
 * Errors a stored row may carry and still be read: what 6.0.0 accepted and this release refuses on a write.
 * SECURITY: an adapter throws for a row it cannot read, and that denies every check, for everyone, until the row is
 * fixed. The evaluator refuses what each of these names on its own, as Indeterminate, so the policy holding it is read
 * and denies where it would have used it, or never reads it, as a role's name. `savePolicy`, `saveRole` and an import
 * still refuse it.
 */
const storedReadable = new WeakSet<IamValidate.IIssue>()

/** Marks `issue` as one a stored row may carry and still be read; see {@link storedReadable}. */
export function readableWhenStored(issue: IamValidate.IIssue): IamValidate.IIssue {
  storedReadable.add(issue)
  return issue
}

/**
 * Whether a stored row that carries `issue` may still be read: a warning, or an error that names only what this
 * release newly refuses; see {@link storedReadable}.
 */
export function isReadableWhenStored(issue: IamValidate.IIssue): boolean {
  return issue.type !== 'error' || storedReadable.has(issue)
}

/**
 * Warns for the first entry of an `in` or `nin` list that starts with `$` and names a root of the request, as
 * `'$subject.id'` does.
 * NOTE: an entry of a list is compared as the text it is, never read from the request, so the package can write a role
 * or a scope named with a `$` as `in [id]`. A deny written as `in ['$subject.id']` never fires.
 */
function warnDollarListEntry(
  operator: 'in' | 'nin',
  list: readonly unknown[],
  path: string,
  issues: IamValidate.IIssue[],
): void {
  const i = list.findIndex((entry) => typeof entry === 'string' && entry.startsWith('$') && namesRoot(entry.slice(1)))
  if (i === -1) return
  issues.push({
    type: 'warning',
    code: 'UNRESOLVABLE_VALUE',
    message:
      `Condition value[${i}] "${String(list[i])}" is compared as that text: "${operator}" reads no path inside its ` +
      'list. To compare with what the request holds there, use "eq" (or "neq") with the path as the value, or ' +
      'isOwner()',
    path: `${path}[${i}]`,
  })
}

/** What the request's `environment.ip` holds, for the warnings below. */
const IP_SPELLING =
  'environment.ip holds an address with no port and no brackets, an IPv4-mapped one as IPv4, and IPv6 in lower case ' +
  'with its zeros compressed'

/**
 * The longest text the spelling checks read: the longest IPv6 address with an IPv4 tail, 45 characters, with brackets,
 * a port and a zone. Longer text names no address the request carries, and is not read.
 */
const MAX_IP_TEXT_LENGTH = 80

/**
 * Warns for an operand of a condition on `environment.ip` that the request never carries in that spelling, naming the
 * spelling to write.
 * SECURITY: the server integrations give `environment.ip` in one spelling, see {@link iamNormalizeIp}. A deny an app
 * wrote as `'::ffff:10.0.0.5'`, to match what a dual-stack listener reported, matches nothing once the request carries
 * `'10.0.0.5'`, and lets the client in. A warning, not an error, so a stored row still loads.
 * SECURITY: the rows are untrusted, so text over {@link MAX_IP_TEXT_LENGTH}, or a pattern over `MAX_REGEX_LENGTH`, is
 * not read, and each check reads its text once, with no pattern that backtracks.
 */
function warnIpSpelling(operator: unknown, value: unknown, path: string, issues: IamValidate.IIssue[]): void {
  const warn = (at: string, message: string): void => {
    issues.push({ type: 'warning', code: 'UNRESOLVABLE_VALUE', message: `${message}. ${IP_SPELLING}`, path: at })
  }
  switch (operator) {
    case 'eq':
    case 'neq':
      // A `$` value is read from the request; it is no spelling of an address.
      if (isIpText(value) && !value.startsWith('$')) {
        const problem = wholeIpProblem(value)
        if (problem !== undefined) warn(path, `Condition value ${problem}`)
      }
      return
    case 'in':
    case 'nin':
      {
        // The first such entry, and how many more, as for a `$` entry: a list may be long, and is untrusted.
        if (!Array.isArray(value)) return
        let first: { at: number; problem: string } | undefined
        let more = 0
        for (const [i, entry] of value.entries()) {
          const problem = isIpText(entry) ? wholeIpProblem(entry) : undefined
          if (problem === undefined) continue
          if (first === undefined) first = { at: i, problem }
          else more++
        }
        if (first === undefined) return
        const rest = more === 0 ? '' : ` (and ${more} more ${more === 1 ? 'entry' : 'entries'} of this list)`
        warn(`${path}[${first.at}]`, `Condition value[${first.at}] ${first.problem}${rest}`)
      }
      return
    case 'starts_with':
    case 'ends_with':
    case 'contains':
      if (isIpText(value) && !value.startsWith('$')) {
        const problem = partIpProblem(value)
        if (problem !== undefined) warn(path, `Condition value ${problem}`)
      }
      return
    case 'matches':
      if (typeof value === 'string' && value.length <= MAX_REGEX_LENGTH && !value.startsWith('$')) {
        const problem = patternIpProblem(value)
        if (problem !== undefined) warn(path, `Condition pattern ${JSON.stringify(value)} ${problem}`)
      }
      return
  }
}

/** Whether `value` is text short enough to be read as an address, see {@link MAX_IP_TEXT_LENGTH}. */
function isIpText(value: unknown): value is string {
  return typeof value === 'string' && value.length <= MAX_IP_TEXT_LENGTH
}

/** Why a whole address is never what `environment.ip` holds, naming the spelling it does hold, or `undefined`. */
function wholeIpProblem(text: string): string | undefined {
  const canonical = iamNormalizeIp(text)
  if (canonical === text) return undefined
  if (canonical === undefined) return `${JSON.stringify(text)} names no address, so environment.ip never equals it`
  return `${JSON.stringify(text)} never equals environment.ip: write ${JSON.stringify(canonical)}`
}

/** Why part of an address is never part of what `environment.ip` holds, or `undefined`. */
function partIpProblem(text: string): string | undefined {
  const canonical = iamNormalizeIp(text)
  if (canonical !== undefined && canonical !== text) {
    return `${JSON.stringify(text)} is no part of environment.ip: write ${JSON.stringify(canonical)}`
  }
  const why = hasMappedPrefix(text)
    ? 'holds "::ffff:", and an IPv4-mapped address arrives as IPv4'
    : text.includes('[') || text.includes(']')
      ? 'holds a bracket'
      : text.includes(':') && text.includes('.')
        ? 'holds a port or an IPv4 address inside IPv6'
        : text !== text.toLowerCase()
          ? `is in capitals: write ${JSON.stringify(text.toLowerCase())}`
          : text.includes(':') && hasLeadingZeroGroup(text)
            ? 'writes an IPv6 group with a leading zero'
            : undefined
  return why === undefined ? undefined : `${JSON.stringify(text)} ${why}, so environment.ip never holds it`
}

/**
 * Why a pattern matches only spellings `environment.ip` never holds, or `undefined`.
 * NOTE: a character class such as `[0-9]` is no bracket of the address, so only an escaped `\[` or `\]` is one, and a
 * pattern that asks for an escaped dot and a colon both asks for a port or an IPv4 address inside IPv6. The colon of
 * a group such as `(?:` or `(?<name>` is no colon of the address.
 */
function patternIpProblem(pattern: string): string | undefined {
  const bare = withoutGroupSyntax(pattern)
  if (hasMappedPrefix(bare)) return 'asks for "::ffff:", and an IPv4-mapped address arrives as IPv4'
  if (bare.includes('\\[') || bare.includes('\\]')) return 'asks for a bracket, and environment.ip holds none'
  if (bare.includes('\\.') && bare.includes(':')) {
    return 'asks for a dot and a colon, so a port or an IPv4 address inside IPv6, and environment.ip holds neither'
  }
  if (hasCapitalHexGroup(bare)) return 'asks for IPv6 in capitals, and environment.ip holds it in lower case'
  return undefined
}

function isHexDigit(c: string): boolean {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

/** Whether `::ffff:` starts an IPv4-mapped address in `text`, not one inside an address such as `1::ffff:2`. */
function hasMappedPrefix(text: string): boolean {
  const lower = text.toLowerCase()
  for (let at = lower.indexOf('::ffff:'); at !== -1; at = lower.indexOf('::ffff:', at + 1)) {
    if (at === 0 || !isHexDigit(lower[at - 1] as string)) return true
  }
  return false
}

/** Whether a group of `text`, after a colon or at its start, is written with a leading zero, as `0db8`. */
function hasLeadingZeroGroup(text: string): boolean {
  for (let i = 0; i < text.length - 1; i++) {
    if (text[i] === '0' && (i === 0 || text[i - 1] === ':') && isHexDigit(text[i + 1] as string)) return true
  }
  return false
}

/** Whether a run of hex digits beside a colon holds a capital, as `DB8:` does; the letter after `\` is an escape. */
function hasCapitalHexGroup(pattern: string): boolean {
  let i = 0
  while (i < pattern.length) {
    if (!isHexDigit(pattern[i] as string)) {
      i += pattern[i] === '\\' ? 2 : 1
      continue
    }
    const start = i
    let capital = false
    for (; i < pattern.length && isHexDigit(pattern[i] as string); i++) {
      const c = pattern[i] as string
      if (c >= 'A' && c <= 'F') capital = true
    }
    if (capital && (pattern[start - 1] === ':' || pattern[i] === ':')) return true
  }
  return false
}

/** `pattern` with each `(?:`, `(?=`, `(?!`, `(?<=`, `(?<!` and `(?<name>` written as `(`. */
function withoutGroupSyntax(pattern: string): string {
  let out = ''
  let i = 0
  while (i < pattern.length) {
    if (pattern[i] === '\\') {
      out += pattern.slice(i, i + 2)
      i += 2
      continue
    }
    if (pattern.startsWith('(?', i)) {
      const next = pattern[i + 2]
      if (next === ':' || next === '=' || next === '!') {
        out += '('
        i += 3
        continue
      }
      if (next === '<') {
        const after = pattern[i + 3]
        const close = after === '=' || after === '!' ? i + 3 : pattern.indexOf('>', i + 3)
        if (close !== -1) {
          out += '('
          i = close + 1
          continue
        }
      }
    }
    out += pattern[i]
    i++
  }
  return out
}

/** Whether `path` starts with a root a condition reads: `subject`, `resource`, `environment`, `action` or `scope`. */
function namesRoot(path: string): boolean {
  const root = path.split('.', 1)[0] ?? ''
  return ALLOWED_ROOTS.has(root) || RESOLVABLE_SHORTHANDS.has(root)
}

/**
 * The patterns one `validatePolicy` or `validateRole` call has screened, and the steps they take on one value
 * together; `undefined` outside one, as for a rule built alone.
 * SECURITY: one check runs every pattern a policy holds on the same value, so each under the limit alone, ten near
 * copies of `foo.*bar.*baz` cost a second of CPU on every check. The patterns of one policy share one budget of
 * {@link MAX_REGEX_STEPS}, the most one may take alone.
 * NOTE: the validators are synchronous, so a call sets this and restores the one it found; see {@link withPatternBudget}.
 * Both limits are new in this release, so a stored row past one is still read, and the evaluator refuses such a
 * policy alone; `stored` is set for a read.
 */
let patternBudget:
  | { count: number; steps: number; overCount: boolean; overSteps: boolean; readonly stored: boolean }
  | undefined

/**
 * Runs `validate` with a fresh pattern budget; see {@link patternBudget}.
 * @param stored - For a stored row: past {@link POLICY_LIMITS.matchesPerPolicy} patterns, the rest are still screened,
 *   so a row with a pattern this release refused when it was saved is not read.
 */
export function withPatternBudget<T>(validate: () => T, stored = false): T {
  const outer = patternBudget
  patternBudget = { count: 0, overCount: false, overSteps: false, steps: 0, stored }
  try {
    return validate()
  } finally {
    patternBudget = outer
  }
}

/** What the screen found for one pattern: why it is refused, whether it compiles, and the steps it takes on a value. */
interface IPatternVerdict {
  readonly reason: string | undefined
  readonly compiles: boolean
  readonly steps: number
}

/** Most pattern verdicts kept; each pattern is at most {@link MAX_REGEX_LENGTH} characters. */
const PATTERN_VERDICTS_MAX = 4_096

/**
 * The verdict of each pattern screened, by its text, latest used last.
 * PERF: an adapter that parses its rows runs the validator on every read, so without this each read of a policy of
 * many patterns screened every one again, about a second for 1,300.
 */
const patternVerdicts = new Map<string, IPatternVerdict>()

/**
 * Whether `reason` names only what 6.0.0 accepted and this release refuses: a stored row that holds such a pattern is
 * read, and the evaluator refuses the pattern on its own (see {@link isReadableWhenStored}).
 * NOTE: the guard asks both last, so a pattern refused for either passed every check 6.0.0 made, and is safe to compile.
 */
function isNewlyRefused(reason: string | undefined): boolean {
  return reason === MISREAD_MODIFIER_REASON || reason === EMPTY_ROUND_REASON
}

/** The screen's verdict on `pattern`, judged once while it is kept; see {@link patternVerdicts}. */
function verdictOf(pattern: string): IPatternVerdict {
  const held = patternVerdicts.get(pattern)
  if (held !== undefined) {
    patternVerdicts.delete(pattern)
    patternVerdicts.set(pattern, held)
    return held
  }
  const result = detectCatastrophicRegex(pattern)
  // SECURITY: compiled only when nothing else refused it, as some refused patterns take seconds to compile. A misread
  // modifier group and a round that reads nothing are refused last, so a pattern refused for one alone passed
  // everything else.
  const compiles = (result.safe || isNewlyRefused(result.reason)) && isCompilableRegex(pattern)
  const steps = result.safe && compiles ? stepsOf(pattern) : 0
  const verdict: IPatternVerdict = { compiles, reason: result.safe ? undefined : result.reason, steps }
  // A pattern past the length limit is refused before it is read, so keeping it would only hold its text.
  if (pattern.length > MAX_REGEX_LENGTH) return verdict
  if (patternVerdicts.size >= PATTERN_VERDICTS_MAX) {
    const oldest = patternVerdicts.keys().next().value
    if (oldest !== undefined) patternVerdicts.delete(oldest)
  }
  patternVerdicts.set(pattern, verdict)
  return verdict
}

/**
 * The steps `pattern` takes on a value of {@link MAX_REGEX_INPUT_LENGTH} characters with what compiling it costs, as
 * the screen adds them up for the limit on one pattern.
 * WARN: the same total as `findTooManySteps` in the conditions; the two must not drift.
 */
function stepsOf(pattern: string): number {
  const branches = parseRegex(pattern)
  const charsOf = charReader(pattern)
  return countSteps(branches, charsOf, MAX_REGEX_INPUT_LENGTH) + LOOKAHEAD_STEPS * countWaysAhead(branches, charsOf)
}

/** The keys of a condition group. */
const GROUP_KEYS = ['all', 'any', 'none'] as const

/**
 * The steps the literal `matches` patterns of `rules` take together, as {@link screenPattern} adds them up. A pattern
 * the screen refuses counts none, since the evaluator refuses it before it runs, and so does one read from the request.
 * NOTE: it reads stored rows, so it walks a value of any shape without a throw, as deep as a condition may nest.
 */
export function rulesPatternSteps(rules: unknown): number {
  if (!Array.isArray(rules)) return 0
  let steps = 0
  try {
    for (const rule of rules) {
      if (rule !== null && typeof rule === 'object') steps += conditionSteps(Reflect.get(rule, 'conditions'), 0)
    }
  } catch {
    // A getter that throws: the evaluator meets it too, and refuses the policy for it.
    return 0
  }
  return steps
}

function conditionSteps(item: unknown, depth: number): number {
  if (item === null || typeof item !== 'object' || depth > MAX_CONDITION_DEPTH) return 0
  const node = item as Record<string, unknown>
  if (node.operator === 'matches') {
    const value = node.value
    return typeof value === 'string' && !value.startsWith('$') ? verdictOf(value).steps : 0
  }
  let steps = 0
  for (const key of GROUP_KEYS) {
    const list = node[key]
    if (!Array.isArray(list)) continue
    for (const child of list) steps += conditionSteps(child, depth + 1)
  }
  return steps
}

/**
 * Screens a literal `matches` pattern, against the budget of the policy or role it is in.
 * NOTE: a pattern refused only as a misread modifier group, or only for a repeated round that reads nothing, is read
 * from a stored row, as 6.0.0 accepted both; see {@link isNewlyRefused}. One that does not compile at all is
 * `ERR_REGEX_INVALID`.
 */
function screenPattern(pattern: string, path: string, issues: IamValidate.IIssue[]): void {
  const budget = patternBudget
  if (budget !== undefined && ++budget.count > POLICY_LIMITS.matchesPerPolicy && !budget.overCount) {
    budget.overCount = true
    issues.push(
      readableWhenStored({
        type: 'error',
        code: 'LIMIT_EXCEEDED',
        message: `Holds more than ${POLICY_LIMITS.matchesPerPolicy} "matches" patterns, the most one policy or role may hold`,
        path,
      }),
    )
  }
  if (budget?.overCount && !budget.stored) return
  const verdict = verdictOf(pattern)
  if (verdict.reason !== undefined && (verdict.compiles || !isNewlyRefused(verdict.reason))) {
    const issue: IamValidate.IIssue = {
      type: 'error',
      code: 'ERR_REGEX_CATASTROPHIC',
      message: `Condition "matches" pattern rejected: ${verdict.reason}`,
      path,
    }
    issues.push(isNewlyRefused(verdict.reason) ? readableWhenStored(issue) : issue)
    return
  }
  if (!verdict.compiles) {
    // An uncompilable pattern is refused at evaluation (Indeterminate); catch it here where the author sees it.
    issues.push({
      type: 'error',
      code: 'ERR_REGEX_INVALID',
      message: 'Condition "matches" pattern is not a valid regular expression',
      path,
    })
    return
  }
  if (budget === undefined) return
  budget.steps += verdict.steps
  if (budget.steps <= MAX_REGEX_STEPS || budget.overSteps) return
  budget.overSteps = true
  issues.push(
    readableWhenStored({
      type: 'error',
      code: 'LIMIT_EXCEEDED',
      message:
        `Its "matches" patterns take more than ${MAX_REGEX_STEPS} steps together on a ${MAX_REGEX_INPUT_LENGTH}-character ` +
        'value, the most one pattern may take, and one check may run them all; drop patterns that match alike, or ' +
        'write simpler ones',
      path,
    }),
  )
}

/** Keys `POLICY_JSON_SCHEMA` declares on a leaf condition. */
const CONDITION_KEYS: ReadonlySet<string> = new Set(['field', 'operator', 'value'])

/**
 * Validate one condition item (leaf or group); groups delegate to {@link validateConditionGroup}.
 *
 * @param input  - The condition item to validate.
 * @param path   - Dot-path prefix used in reported issues.
 * @param issues - Array to push validation issues into.
 * @param depth  - Current nesting depth (defaults to `0`; bounded by `MAX_CONDITION_DEPTH`).
 */
export function validateConditionItem(input: unknown, path: string, issues: IamValidate.IIssue[], depth = 0): void {
  if (!isPlainObjectLike(input)) {
    issues.push({
      type: 'error',
      code: 'INVALID_CONDITION',
      message: 'Condition must be an object',
      path,
    })
    return
  }

  const obj = input

  if ('field' in obj) {
    checkKnownKeys(obj, CONDITION_KEYS, path, issues)
    if (typeof obj.field !== 'string' || !obj.field) {
      issues.push({
        type: 'error',
        code: 'MISSING_FIELD',
        message: 'Condition must have a non-empty string "field"',
        path: `${path}.field`,
      })
    } else if (obj.field.length > MAX_FIELD_LENGTH) {
      issues.push({
        type: 'error',
        code: 'LIMIT_EXCEEDED',
        message: `Condition field is ${obj.field.length} chars; limit is ${MAX_FIELD_LENGTH}`,
        path: `${path}.field`,
      })
    } else if (!isResolvablePath(obj.field)) {
      issues.push({
        type: 'warning',
        code: 'UNRESOLVABLE_FIELD',
        message: hasEmptySegment(obj.field)
          ? `Condition field "${obj.field}" has an empty segment, so it reads nothing and the condition is ` +
            'Indeterminate on every request: its policy votes deny if it carries any deny rule, and its default ' +
            'effect otherwise'
          : `Condition field "${obj.field}" does not resolve at evaluation time (expected a subject/resource/` +
            'environment root or the shorthand action/scope, and no __proto__/constructor/prototype segment)' +
            nullOperandNote(obj.operator, obj.value),
        path: `${path}.field`,
      })
    }
    const operator = typeof obj.operator === 'string' && VALID_OPERATORS.has(obj.operator) ? obj.operator : null
    if (operator === null) {
      issues.push({
        type: 'error',
        code: 'INVALID_OPERATOR',
        message: `Invalid operator "${toErrorText(obj.operator)}"`,
        path: `${path}.operator`,
      })
    } else if (!VALUELESS_OPERATORS.has(operator)) {
      // SECURITY: missing and `undefined` are one case, since JSON drops the key. A `null` operand equals a missing
      // attribute, so the guard would pass for exactly the subjects it excludes.
      if (!('value' in obj) || obj.value === undefined) {
        issues.push({
          type: 'error',
          code: 'MISSING_VALUE',
          message: `Operator "${operator}" requires a "value"`,
          path: `${path}.value`,
        })
      } else if (!(typeof obj.value === 'string' && obj.value.startsWith('$'))) {
        // A `$` value resolves from the request, so its type is unknown here. The evaluator applies the same
        // `OPERAND_TYPES` table on read.
        const expected = OPERAND_TYPES.get(operator)
        if (expected !== undefined && !operandHasType(expected, obj.value)) {
          const issue: IamValidate.IIssue = {
            type: 'error',
            code: 'OPERAND_TYPE_MISMATCH',
            message: `Operator "${operator}" expects ${OPERAND_WANTED[expected]}; the value ${operandProblem(expected, obj.value) ?? 'is refused'}`,
            path: `${path}.value`,
          }
          // 6.0.0 took any text for `before` and `after`. The evaluator refuses what this one does on its own.
          issues.push(expected === 'temporal' && typeof obj.value === 'string' ? readableWhenStored(issue) : issue)
        }
      }
    }
    if (typeof obj.value === 'string' && obj.value.length > MAX_CONDITION_VALUE_LENGTH) {
      issues.push({
        type: 'error',
        code: 'LIMIT_EXCEEDED',
        message: `Condition value is ${obj.value.length} chars; limit is ${MAX_CONDITION_VALUE_LENGTH}`,
        path: `${path}.value`,
      })
    } else if (Array.isArray(obj.value)) {
      for (const [i, entry] of obj.value.entries()) {
        if (typeof entry === 'string' && entry.length > MAX_CONDITION_VALUE_LENGTH) {
          issues.push({
            type: 'error',
            code: 'LIMIT_EXCEEDED',
            message: `Condition value[${i}] is ${entry.length} chars; limit is ${MAX_CONDITION_VALUE_LENGTH}`,
            path: `${path}.value[${i}]`,
          })
          break
        }
      }
    }
    if (typeof obj.value === 'string' && obj.value.startsWith('$') && !isResolvablePath(obj.value.slice(1))) {
      issues.push({
        type: 'warning',
        code: 'UNRESOLVABLE_VALUE',
        message: `Condition value "${obj.value}" references an unresolvable path`,
        path: `${path}.value`,
      })
    }
    // SECURITY: `matches` compiles its value, so catastrophic patterns are refused before they reach the store. A
    // `$`-sourced pattern is a ReDoS vector that `evalCondition` refuses, leaving the policy indeterminate.
    if (obj.operator === 'matches' && typeof obj.value === 'string' && obj.value.startsWith('$')) {
      issues.push({
        type: 'error',
        code: 'ERR_REGEX_USER_SOURCED',
        message:
          'Condition "matches" pattern is read from request data. This is refused at evaluation time ' +
          '(a caller-supplied pattern is a ReDoS vector): the condition raises, which makes the policy ' +
          'indeterminate rather than false. An indeterminate policy still votes - deny if it carries any ' +
          'deny rule - so do not read this as "the rule is inert". Use a literal pattern.',
        path: `${path}.value`,
      })
    }
    if (obj.operator === 'matches' && typeof obj.value === 'string' && !obj.value.startsWith('$')) {
      screenPattern(obj.value, `${path}.value`, issues)
    }
    if ((obj.operator === 'in' || obj.operator === 'nin') && Array.isArray(obj.value)) {
      warnDollarListEntry(obj.operator, obj.value, `${path}.value`, issues)
    }
    if (obj.field === 'environment.ip') warnIpSpelling(obj.operator, obj.value, `${path}.value`, issues)
  } else {
    validateConditionGroup(input, path, issues, depth)
  }
}

/**
 * Validate a condition group `{ all | any | none: ConditionItem[] }`; depth-bounded.
 *
 * @param input  - The condition group to validate.
 * @param path   - Dot-path prefix used in reported issues.
 * @param issues - Array to push validation issues into.
 * @param depth  - Current nesting depth (defaults to `0`; bounded by `MAX_CONDITION_DEPTH`).
 */
export function validateConditionGroup(input: unknown, path: string, issues: IamValidate.IIssue[], depth = 0): void {
  // SECURITY: keep `>=` identical to `evalConditionGroup`, which fails closed at this depth. `>` would validate a
  // deny rule one level too deep to ever fire.
  if (depth >= MAX_CONDITION_DEPTH) {
    issues.push({
      type: 'error',
      code: 'LIMIT_EXCEEDED',
      message: `Condition nesting exceeds MAX_CONDITION_DEPTH (${MAX_CONDITION_DEPTH})`,
      path,
    })
    return
  }
  if (typeof input !== 'object' || input === null) {
    issues.push({
      type: 'error',
      code: 'INVALID_CONDITION',
      message: 'Condition group must be an object',
      path,
    })
    return
  }

  const present = (['all', 'any', 'none'] as const).filter((k) => k in input)

  if (present.length === 0) {
    issues.push({
      type: 'error',
      code: 'INVALID_CONDITION',
      message: 'Condition group must have "all", "any", or "none" key',
      path,
    })
    return
  }

  // SECURITY: `evalConditionGroup` reads one key and ignores the rest, so `{ all, any }` would honour only half.
  if (present.length > 1) {
    issues.push({
      type: 'error',
      code: 'INVALID_CONDITION',
      message: `Condition group has ${present.join(' and ')}; exactly one of "all", "any" or "none" is evaluated`,
      path,
    })
    return
  }

  const groupKey = present[0]
  if (groupKey === undefined) return
  if (isPlainObjectLike(input)) checkKnownKeys(input, new Set([groupKey]), path, issues)

  const items = Reflect.get(input, groupKey)
  if (!Array.isArray(items)) {
    issues.push({
      type: 'error',
      code: 'INVALID_CONDITION',
      message: `"${groupKey}" must be an array`,
      path: `${path}.${groupKey}`,
    })
    return
  }

  for (const [i, item] of items.entries()) {
    validateConditionItem(item, `${path}.${groupKey}[${i}]`, issues, depth + 1)
  }
}

/**
 * Validates one of a rule's `actions`/`resources` arrays: non-empty, capped, and each entry a control-char-free
 * string. Shared because both arrays are checked the same way, down to the message wording.
 */
function validateRuleList(
  rule: Record<string, unknown>,
  field: 'actions' | 'resources',
  noun: 'Action' | 'Resource',
  limit: number,
  path: string,
  issues: IamValidate.IIssue[],
): void {
  const list = rule[field]
  if (!Array.isArray(list) || list.length === 0) {
    issues.push({
      type: 'error',
      code: 'MISSING_FIELD',
      message: `Rule must have a non-empty "${field}" array`,
      path: `${path}.${field}`,
    })
    return
  }
  if (list.length > limit) {
    issues.push({
      type: 'error',
      code: 'LIMIT_EXCEEDED',
      message: `Rule has ${list.length} ${field}; limit is ${limit}`,
      path: `${path}.${field}`,
    })
  }
  for (const [i, entry] of list.entries()) {
    if (typeof entry !== 'string') {
      issues.push({
        type: 'error',
        code: 'INVALID_TYPE',
        message: `${noun} must be a string`,
        path: `${path}.${field}[${i}]`,
      })
    } else if (hasControlChar(entry)) {
      issues.push({
        type: 'error',
        code: 'INVALID_TYPE',
        message: `${noun} must not contain control characters`,
        path: `${path}.${field}[${i}]`,
      })
    }
  }
}

/**
 * Validate a Rule's shape (id, effect, priority, actions, resources, optional conditions).
 *
 * @param input  - The rule object to validate.
 * @param path   - Dot-path prefix used in reported issues.
 * @param issues - Array to push validation issues into.
 */
export function validateRuleShape(input: unknown, path: string, issues: IamValidate.IIssue[]): void {
  if (!isPlainObjectLike(input)) {
    issues.push({ type: 'error', code: 'INVALID_RULE', message: 'Rule must be an object', path })
    return
  }

  const rule = input
  checkKnownKeys(rule, RULE_KEYS, path, issues)

  if (typeof rule.id !== 'string' || !rule.id) {
    issues.push({
      type: 'error',
      code: 'MISSING_FIELD',
      message: 'Rule must have a non-empty string "id"',
      path: `${path}.id`,
    })
  }

  if (typeof rule.effect !== 'string' || !VALID_EFFECTS.has(rule.effect)) {
    issues.push({
      type: 'error',
      code: 'INVALID_EFFECT',
      message: `Invalid effect "${toErrorText(rule.effect)}". Must be "allow" or "deny"`,
      path: `${path}.effect`,
    })
  }

  if (typeof rule.priority !== 'number' || !Number.isFinite(rule.priority)) {
    issues.push({
      type: 'error',
      code: 'INVALID_TYPE',
      message: 'Rule "priority" must be a finite number (NaN/Infinity break highest-priority ranking)',
      path: `${path}.priority`,
    })
  }

  // `IRule` types both; `explain()` renders `description` and admin surfaces spread `metadata`.
  if (rule.description !== undefined && typeof rule.description !== 'string') {
    issues.push({
      type: 'error',
      code: 'INVALID_TYPE',
      message: 'Rule "description" must be a string if provided',
      path: `${path}.description`,
    })
  }

  if (rule.metadata !== undefined && !isPlainObjectLike(rule.metadata)) {
    issues.push({
      type: 'error',
      code: 'INVALID_TYPE',
      message: 'Rule "metadata" must be an object if provided',
      path: `${path}.metadata`,
    })
  }

  validateRuleList(rule, 'actions', 'Action', POLICY_LIMITS.actionsPerRule, path, issues)
  validateRuleList(rule, 'resources', 'Resource', POLICY_LIMITS.resourcesPerRule, path, issues)

  // Required by IRule and the schema, so a row without it never reaches the engine. Non-object values are reported by
  // validateConditionGroup below.
  if (rule.conditions === undefined) {
    issues.push({
      type: 'error',
      code: 'MISSING_FIELD',
      message: 'Rule must have a "conditions" object (use `{ all: [] }` for an unconditional rule)',
      path: `${path}.conditions`,
    })
  }

  // Warn on unconditional allow * * (super-admin vs. mistake ambiguity).
  if (rule.effect === 'allow' && Array.isArray(rule.actions) && Array.isArray(rule.resources)) {
    const allActions = rule.actions.length === 1 && rule.actions[0] === '*'
    const allResources = rule.resources.length === 1 && rule.resources[0] === '*'
    const conditionArrLen = (cond: unknown, key: string): number => {
      if (cond === null || typeof cond !== 'object') return 0
      const arr = Reflect.get(cond, key)
      return Array.isArray(arr) ? arr.length : 0
    }
    const cond = rule.conditions
    const hasConditions =
      conditionArrLen(cond, 'all') > 0 || conditionArrLen(cond, 'any') > 0 || conditionArrLen(cond, 'none') > 0
    if (allActions && allResources && !hasConditions) {
      issues.push({
        type: 'warning',
        code: 'BROAD_ALLOW',
        message:
          'Rule allows every action on every resource with no conditions. This is the broadest possible grant - confirm it is intentional.',
        path,
      })
    }
  }

  // Indexer cost is actions x resources per rule. Bound the cartesian even when
  // each list passes its own cap, so a 99x99 rule doesn't slip through.
  if (Array.isArray(rule.actions) && Array.isArray(rule.resources)) {
    const cartesian = rule.actions.length * rule.resources.length
    if (cartesian > POLICY_LIMITS.cartesianPerRule) {
      issues.push({
        type: 'error',
        code: 'LIMIT_EXCEEDED',
        message: `Rule actionxresource cartesian is ${cartesian}; limit is ${POLICY_LIMITS.cartesianPerRule}`,
        path,
      })
    }
  }

  if (rule.conditions !== undefined) {
    validateConditionGroup(rule.conditions, `${path}.conditions`, issues)
  }
}
