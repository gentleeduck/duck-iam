import type { IamValidate } from '../core/validate/validate.types'

/** A row the caller can no longer reach: a store that keeps their object serves later edits to it. */
export function iamCloneRow<T>(row: T): T {
  return structuredClone(row)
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
  return lostIn(row, copy, at) ? pathOf(at) : null
}

/**
 * Whether `copy` lost a key `row` shows, leaving in `at` the keys that lead to it.
 * NOTE: recursion, at most {@link MAX_WALK_DEPTH} deep, so that what is pending is one key a level and not every item of
 * every list met.
 */
function lostIn(row: unknown, copy: unknown, at: Array<string | number>): boolean {
  if (typeof row !== 'object' || row === null) return false
  if (at.length > MAX_WALK_DEPTH || typeof copy !== 'object' || copy === null) return true
  if (Array.isArray(row)) {
    for (let i = 0; i < row.length; i++) {
      const value: unknown = row[i]
      // The first hole: whatever follows it is read only after the hole is, and the hole is refused.
      if (value === undefined) return false
      at.push(i)
      if (lostAt(value, Reflect.get(copy, i), at)) return true
      at.pop()
    }
    return false
  }
  for (const key of READ_KEYS) {
    const value: unknown = Reflect.get(row, key)
    if (value === undefined) continue
    at.push(key)
    const kept: unknown = Reflect.get(copy, key)
    if (OPAQUE_KEYS.has(key) ? kept === undefined : lostAt(value, kept, at)) return true
    at.pop()
  }
  return false
}

/** Whether `kept`, the copy of `value`, is missing or lost a key `value` shows. */
function lostAt(value: unknown, kept: unknown, at: Array<string | number>): boolean {
  return kept === undefined || lostIn(value, kept, at)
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
