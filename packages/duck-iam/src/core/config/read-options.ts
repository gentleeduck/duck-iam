/**
 * One reader for the option objects the package is configured with: an engine config, a server setup, an adapter's or
 * an invalidator's options. Internal: not exported from the package.
 *
 * SECURITY: a spread (`{ ...input }`) and `Object.keys` see only own enumerable keys, so a config built from a class
 * with getters or from `Object.create(defaults)` lost those options, and the default each left in place could widen
 * access: `scopeCombine` fell back to `'union'`, which hands a subject every ancestor scope's roles. A key the reader
 * does not know was ignored the same way, so a misspelt `scopeCombine` did the same. TypeScript catches such a key
 * only in an object literal written at the call, and JavaScript never.
 *
 * @example
 * ```ts
 * const KNOWN: IamKnownOptions<IOptions> = { mode: true, ttl: true }
 * const options = iamReadOptions<IOptions>(input, KNOWN, (problem) =>
 *   throwIamError('IAM_..._INVALID', { ...what the code's detail names, from `problem` }),
 * )
 * ```
 */

import { iamIsObjectPrototype } from '../../shared/plain-object'

/**
 * The option keys an options object may hold, as a record, so the compiler checks it against the options type: a key
 * the type gains and the record lacks, or one the record names and the type lacks, is an error.
 */
export type IamKnownOptions<T> = { readonly [K in keyof Required<T>]: true }

/**
 * What is wrong with an options object. `'not-an-object'`: the options are `null`, an array or no object at all, and
 * `got` says which, as `'null'`, `'an array'`, `'a string'`. `'unknown-option'`: `key` is no option, and `nearest` is
 * the option it was most likely meant as, when one is close in spelling or holds it whole, in any case.
 */
export type IamOptionsProblem =
  | { readonly reason: 'not-an-object'; readonly got: string }
  | { readonly reason: 'unknown-option'; readonly key: string; readonly nearest: string | undefined }

/** How {@link iamOptionsProblem} and {@link iamReadOptions} treat a method a class or a prototype defines. */
export interface IamReadOptionsSettings {
  /**
   * `true` when each option is a function, as an engine's hooks are: a method a prototype defines is then an option
   * like any other, and one with an unknown name is refused. Defaults to `false`: such a method is the class's own
   * helper, which a getter may call, and is not checked.
   */
  readonly methodsAreOptions?: boolean
}

/**
 * The first problem with `input` as options whose keys are those of `known`, or `undefined` when there is none.
 * Checks every string key `input` holds, own or inherited, enumerable or not, up to `Object.prototype`, which it never
 * reads: a class's getters and fields, and what `Object.create(defaults)` inherits, are options like an own key. It
 * passes a prototype's `constructor` and, unless `settings.methodsAreOptions`, the methods a prototype defines.
 * NOTE: it reads no option, so no getter runs. PERF: for a plain object (its prototype `Object.prototype` or `null`) it
 * walks the own enumerable keys and allocates nothing unless it finds a problem; a key defined as not enumerable on a
 * plain object is not checked there, though {@link iamReadOptions} still reads it when it is known.
 */
export function iamOptionsProblem(
  input: unknown,
  known: object,
  settings?: IamReadOptionsSettings,
): IamOptionsProblem | undefined {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    return { got: describeNonObject(input), reason: 'not-an-object' }
  }
  const proto: unknown = Object.getPrototypeOf(input)
  if (proto === null || iamIsObjectPrototype(proto)) {
    for (const key in input) {
      if (Object.hasOwn(input, key) && !Object.hasOwn(known, key)) return unknownOption(key, known)
    }
    return undefined
  }
  const methodsAreOptions = settings?.methodsAreOptions === true
  for (let level: object | null = input; level !== null && !iamIsObjectPrototype(level); ) {
    const ownLevel = level === input
    for (const key of Object.getOwnPropertyNames(level)) {
      if (Object.hasOwn(known, key)) continue
      if (!ownLevel && (key === 'constructor' || (!methodsAreOptions && isMethod(level, key)))) continue
      return unknownOption(key, known)
    }
    level = Object.getPrototypeOf(level)
  }
  return undefined
}

/**
 * The options `input` holds, each key of `known` read once by name into a new plain object, after `refuse` is handed
 * the first {@link iamOptionsProblem}. A key is read wherever `input` holds it below `Object.prototype`: own, a getter
 * a class defines, or inherited from `Object.create(defaults)`. A key `input` does not hold, or holds as `undefined`,
 * is left out, so the caller's default applies.
 * NOTE: the values are not copied: an object option, such as an adapter, stays the caller's. Nor is any checked: a
 * required option may be missing, and each value is the caller's to validate. Each getter runs once, so a value that
 * changes between reads is the one read here.
 * SECURITY: the copy, never `input`, is what the caller keeps and spreads: an option changed on `input` later reaches
 * nothing built from it.
 *
 * @template T - The options type; pass it, as it cannot be inferred from `known`.
 * @param input - The options as given, of any shape.
 * @param known - Every option key of `T`.
 * @param refuse - Throws the caller's own coded error for the problem. If it returns, a `TypeError` is thrown.
 * @param settings - See {@link IamReadOptionsSettings}.
 */
export function iamReadOptions<T extends object>(
  input: unknown,
  known: IamKnownOptions<T>,
  refuse: (problem: IamOptionsProblem) => never,
  settings?: IamReadOptionsSettings,
): T {
  const problem = iamOptionsProblem(input, known, settings)
  if (problem !== undefined) {
    const reason: string = problem.reason
    refuse(problem)
    throw new TypeError(`[@gentleduck/iam:config] options refused: ${reason}`)
  }
  const from = input as Record<string, unknown>
  const copy: Record<string, unknown> = {}
  for (const key in known) {
    if (!Object.hasOwn(known, key) || !holds(from, key)) continue
    const value = from[key]
    if (value !== undefined) copy[key] = value
  }
  return copy as T
}

/** Whether `input` or a prototype of it below `Object.prototype` holds `key` as its own. */
function holds(input: object, key: string): boolean {
  for (let level: object | null = input; level !== null && !iamIsObjectPrototype(level); ) {
    if (Object.hasOwn(level, key)) return true
    level = Object.getPrototypeOf(level)
  }
  return false
}

/** Whether `key` on `level` is a method: a data property holding a function. A getter is not. */
function isMethod(level: object, key: string): boolean {
  const descriptor = Object.getOwnPropertyDescriptor(level, key)
  return descriptor !== undefined && 'value' in descriptor && typeof descriptor.value === 'function'
}

function unknownOption(key: string, known: object): IamOptionsProblem {
  return { key, nearest: nearestKey(key, Object.keys(known)), reason: 'unknown-option' }
}

/** `value`, which is no object of options, as a refusal names it. */
function describeNonObject(value: unknown): string {
  if (value === null) return 'null'
  if (value === undefined) return 'undefined'
  if (Array.isArray(value)) return 'an array'
  return `a ${typeof value}`
}

/** The known key `key` was most likely meant as: close in spelling, or one it holds whole, in any case. */
function nearestKey(key: string, known: readonly string[]): string | undefined {
  const typed = key.toLowerCase()
  let best: string | undefined
  let bestDistance = Number.POSITIVE_INFINITY
  for (const candidate of known) {
    const name = candidate.toLowerCase()
    const distance = editDistance(typed, name)
    const close = distance <= Math.max(2, Math.floor(Math.max(typed.length, name.length) * 0.4))
    if ((close || typed.includes(name) || name.includes(typed)) && distance < bestDistance) {
      best = candidate
      bestDistance = distance
    }
  }
  return best
}

/** The Levenshtein distance between two strings. */
function editDistance(a: string, b: string): number {
  let previous = Array.from({ length: b.length + 1 }, (_, i) => i)
  for (let i = 1; i <= a.length; i++) {
    const current = [i]
    for (let j = 1; j <= b.length; j++) {
      const substitution = (previous[j - 1] as number) + (a[i - 1] === b[j - 1] ? 0 : 1)
      current[j] = Math.min((previous[j] as number) + 1, (current[j - 1] as number) + 1, substitution)
    }
    previous = current
  }
  return previous[b.length] as number
}
