import type { IamValidate } from '../core/validate/validate.types'

/** A row the caller can no longer reach: a store that keeps their object serves later edits to it. */
export function iamCloneRow<T>(row: T): T {
  return structuredClone(row)
}

/**
 * {@link iamCloneRow} for a row a save or a seed stores: when no copy can be made of it, `refuse` is handed the issue,
 * at the first value that cannot be copied.
 * NOTE: `structuredClone` throws its own `DataCloneError` for a function, a symbol, a `Proxy` and the like, with no
 * code and no path, and a `RangeError` for a value nested deeper than the stack: about 2,200 levels on Node, which a
 * `metadata` of a few kB reaches. Any other error, such as one a getter of the row throws, is the caller's and is thrown
 * as it is.
 */
export function iamCopyRow<T>(row: T, refuse: (issue: IamValidate.IIssue) => never): T {
  try {
    return structuredClone(row)
  } catch (error) {
    if (isErrorNamed(error, 'RangeError')) return refuse(tooDeepIssue(failingAt(row, overflowsCopy, false, true)))
    if (!isDataCloneError(error)) throw error
    return refuse({
      type: 'error',
      code: 'INVALID_TYPE',
      message:
        'is a value no copy can be made of, such as a function, a symbol or a Proxy; write the row as plain data',
      path: failingAt(row, cannotCopy, false),
    })
  }
}

/**
 * The issue for the first value in `copy` that JSON cannot write, such as a `bigint` or an object that holds itself, or
 * `null` when JSON writes all of it. `JSON.stringify` throws its own `TypeError` for either, with no code and no path,
 * and a `RangeError` for a value nested deeper than the stack: about 40,000 levels on Bun, whose copy goes deeper.
 */
export function iamUnwritableAsJson(copy: unknown): IamValidate.IIssue | null {
  try {
    JSON.stringify(copy)
    return null
  } catch (error) {
    if (isErrorNamed(error, 'RangeError')) return tooDeepIssue(failingAt(copy, overflowsJson, false, true))
    if (!isErrorNamed(error, 'TypeError')) throw error
    return {
      type: 'error',
      code: 'INVALID_TYPE',
      message:
        'is a value JSON cannot write, such as a bigint or an object that holds itself; a stored row must be JSON data',
      path: failingAt(copy, cannotWriteAsJson, true),
    }
  }
}

/**
 * The issue for a value nested deeper than a copy or JSON can go, at `path`.
 * SECURITY: thrown as it was, the `RangeError` reached a server's admin route as a 500, not the 400 of a refused row.
 */
function tooDeepIssue(path: string): IamValidate.IIssue {
  return {
    type: 'error',
    code: 'LIMIT_EXCEEDED',
    message: 'is nested too deep to copy or to write as JSON; keep free-form data such as metadata a few levels deep',
    path,
  }
}

/** Whether `error` is what `structuredClone` throws for a value it cannot copy. */
function isDataCloneError(error: unknown): boolean {
  return isErrorNamed(error, 'DataCloneError')
}

/**
 * Whether `error` is an error named `name`, read without trusting it: a `name` that cannot be read is no match.
 * SECURITY: by name, not `instanceof`. On the edge runtime the error a copy or JSON throws can come from another realm,
 * so `instanceof RangeError` failed, and an admin route answered 500, not the coded 400, for a row nested too deep.
 */
function isErrorNamed(error: unknown, name: 'RangeError' | 'TypeError' | 'DataCloneError'): boolean {
  if (typeof error !== 'object' || error === null) return false
  try {
    return Reflect.get(error, 'name') === name
  } catch {
    return false
  }
}

/** Whether a copy of `value` overflows the stack. */
function overflowsCopy(value: unknown): boolean {
  try {
    structuredClone(value)
    return false
  } catch (error) {
    return isErrorNamed(error, 'RangeError')
  }
}

/** Whether `JSON.stringify` of `value` overflows the stack. */
function overflowsJson(value: unknown): boolean {
  try {
    JSON.stringify(value)
    return false
  } catch (error) {
    return isErrorNamed(error, 'RangeError')
  }
}

/** Whether `structuredClone` refuses `value`. */
function cannotCopy(value: unknown): boolean {
  try {
    structuredClone(value)
    return false
  } catch (error) {
    return isDataCloneError(error)
  }
}

/** Whether `JSON.stringify` refuses `value`. */
function cannotWriteAsJson(value: unknown): boolean {
  try {
    JSON.stringify(value)
    return false
  } catch (error) {
    return isErrorNamed(error, 'TypeError')
  }
}

/** A key of a list that is one of its indices. */
const INDEX = /^(?:0|[1-9]\d*)$/

/**
 * The path to the value in `row` that `refuses` refuses while it accepts everything that value holds, found from the
 * top. With `loops` set, a key that leads back to a value above it is the one reported. With `opaque` set, the walk
 * stops at a key whose value the validators check whole, such as `metadata`, so a value nested thousands deep is named
 * by where it starts.
 * PERF: runs only once `row` was refused, so a save that copies pays nothing. Each step down asks `refuses` of what one
 * value holds, for at most {@link MAX_WALK_DEPTH} steps.
 */
function failingAt(row: unknown, refuses: (value: unknown) => boolean, loops: boolean, opaque = false): string {
  const at: Array<string | number> = []
  const above = new Set<unknown>()
  let value = row
  try {
    while (typeof value === 'object' && value !== null && at.length < MAX_WALK_DEPTH) {
      above.add(value)
      const next = refusedIn(value, above, refuses, loops)
      if (next === undefined) break
      at.push(next.step)
      if (next.loop || (opaque && typeof next.step === 'string' && OPAQUE_KEYS.has(next.step))) break
      value = next.value
    }
  } catch {
    // A `Proxy` whose trap throws: the value reached so far is the one to name.
  }
  return pathOf(at)
}

/** The first key of `value` whose value `refuses` refuses, or that leads back to a value `above` when `loops` is set. */
function refusedIn(
  value: object,
  above: ReadonlySet<unknown>,
  refuses: (value: unknown) => boolean,
  loops: boolean,
): { readonly step: string | number; readonly value: unknown; readonly loop: boolean } | undefined {
  const list = Array.isArray(value)
  for (const key of Object.keys(value)) {
    const held: unknown = Reflect.get(value, key)
    const step = list && INDEX.test(key) ? Number(key) : key
    // A copy keeps a value that holds itself, so only JSON refuses one.
    if (above.has(held)) {
      if (loops) return { step, value: held, loop: true }
      continue
    }
    if (refuses(held)) return { step, value: held, loop: false }
  }
  return undefined
}

/**
 * The keys the validators and the engine read on a row and on what it holds: a policy, its `targets`, a rule, a role,
 * a permission, a condition group and a condition.
 */
const READ_KEYS: readonly string[] = [
  'id',
  'name',
  'description',
  'version',
  'algorithm',
  'rules',
  'targets',
  'actions',
  'resources',
  'roles',
  'effect',
  'priority',
  'conditions',
  'metadata',
  'permissions',
  'inherits',
  'scope',
  'action',
  'resource',
  'all',
  'any',
  'none',
  'field',
  'operator',
  'value',
]

/** Keys whose value the validators check whole, so the walk does not look inside it. */
const OPAQUE_KEYS: ReadonlySet<string> = new Set(['metadata', 'value'])

/** Deeper than any row the validators accept, a condition group nested to the limit included. */
const MAX_WALK_DEPTH = 64

/**
 * The path of the first key that `row` shows and `copy` does not hold, or `null` when the copy holds them all.
 * SECURITY: a copy holds only an object's own enumerable data. The validators and the engine also read a getter of a
 * class, an inherited key and a key that is not enumerable, so a row written with one passed the check and was stored
 * without it: a condition group came out as `{}`, which reads as no condition, and a grant's `conditions` or a policy's
 * `targets` went missing. Each grants more than the row as written.
 * NOTE: presence only. The copy is validated after this, so a getter that answers one way to the check and another to
 * the copy cannot store what the check refuses. A list is walked up to its first hole: the validators and the engine
 * read a list by index and refuse a hole, and read nothing after it first.
 * PERF: one read of each key above on each object of the row, and a path only for the key it reports. Runs on a save,
 * never on a check.
 */
export function iamLostInCopy(row: unknown, copy: unknown): string | null {
  const at: Array<string | number> = []
  return lostIn(row, copy, at) === undefined ? null : pathOf(at)
}

/**
 * The issue a save or a seed reports for what {@link iamLostInCopy} finds, or `null` when the copy holds every key: a
 * key the copy lost, or a row nested deeper than the walk goes, which it cannot tell from one.
 */
export function iamCopyLossIssue(row: unknown, copy: unknown): IamValidate.IIssue | null {
  const at: Array<string | number> = []
  const loss = lostIn(row, copy, at)
  if (loss === undefined) return null
  return loss === 'deep' ? walkTooDeepIssue(pathOf(at)) : iamLostKeyIssue(pathOf(at))
}

/** What the walk found: a key the copy lost, or a row deeper than {@link MAX_WALK_DEPTH}, where it stopped. */
type Loss = 'lost' | 'deep'

/**
 * What `copy` lost of a key `row` shows, if anything, leaving in `at` the keys that lead to it.
 * NOTE: recursion, at most {@link MAX_WALK_DEPTH} deep, so that what is pending is one key a level and not every item of
 * every list met.
 */
function lostIn(row: unknown, copy: unknown, at: Array<string | number>): Loss | undefined {
  if (typeof row !== 'object' || row === null) return undefined
  if (at.length > MAX_WALK_DEPTH) return 'deep'
  if (typeof copy !== 'object' || copy === null) return 'lost'
  if (Array.isArray(row)) {
    for (let i = 0; i < row.length; i++) {
      const value: unknown = row[i]
      // The first hole: whatever follows it is read only after the hole is, and the hole is refused.
      if (value === undefined) return undefined
      at.push(i)
      const loss = lostAt(value, Reflect.get(copy, i), at)
      if (loss !== undefined) return loss
      at.pop()
    }
    return undefined
  }
  for (const key of READ_KEYS) {
    const value: unknown = Reflect.get(row, key)
    if (value === undefined) continue
    at.push(key)
    const kept: unknown = Reflect.get(copy, key)
    const loss = OPAQUE_KEYS.has(key) ? (kept === undefined ? 'lost' : undefined) : lostAt(value, kept, at)
    if (loss !== undefined) return loss
    at.pop()
  }
  return undefined
}

/** What `kept`, the copy of `value`, lost: all of it when it is missing, or a key `value` shows. */
function lostAt(value: unknown, kept: unknown, at: Array<string | number>): Loss | undefined {
  return kept === undefined ? 'lost' : lostIn(value, kept, at)
}

/** `rules[0].conditions.all[1]` for the keys `['rules', 0, 'conditions', 'all', 1]`. */
function pathOf(at: readonly (string | number)[]): string {
  let path = ''
  for (const step of at) {
    if (typeof step === 'number') path = `${path}[${step}]`
    else path = path === '' ? step : `${path}.${step}`
  }
  return path
}

/**
 * The issue for a row nested deeper than {@link MAX_WALK_DEPTH}, at the path where the walk stopped.
 * NOTE: a save validates the row first, which refuses a condition group nested more than 10 deep, so only a memory
 * adapter seed, which is not validated, gets this far. Such a row grants nothing: a check refuses the group.
 */
function walkTooDeepIssue(path: string): IamValidate.IIssue {
  return {
    type: 'error',
    code: 'LIMIT_EXCEEDED',
    message: `is nested deeper than ${MAX_WALK_DEPTH} steps, past any row the validators accept and past what a check reads; write the row with fewer levels`,
    path,
  }
}

/** The issue a save reports for the key {@link iamLostInCopy} found. */
export function iamLostKeyIssue(path: string): IamValidate.IIssue {
  return {
    type: 'error',
    code: 'INVALID_TYPE',
    message:
      'is a getter, an inherited key or a key that is not enumerable, which the stored copy leaves out; write the row ' +
      'as plain objects',
    path,
  }
}
