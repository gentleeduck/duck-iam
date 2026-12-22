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
 * the copy cannot store what the check refuses.
 * PERF: one read of each key above on each object of the row. Runs on a save, never on a check.
 */
export function iamLostInCopy(row: unknown, copy: unknown): string | null {
  const pending: Array<readonly [unknown, unknown, string, number]> = [[row, copy, '', 0]]
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const [from, to, path, depth] = next
    if (typeof from !== 'object' || from === null) continue
    if (depth > MAX_WALK_DEPTH || typeof to !== 'object' || to === null) return path
    if (Array.isArray(from)) {
      for (let i = 0; i < from.length; i++) pending.push([from[i], Reflect.get(to, i), `${path}[${i}]`, depth + 1])
      continue
    }
    for (const key of READ_KEYS) {
      const value: unknown = Reflect.get(from, key)
      if (value === undefined) continue
      const at = path === '' ? key : `${path}.${key}`
      const kept: unknown = Reflect.get(to, key)
      if (kept === undefined) return at
      if (!OPAQUE_KEYS.has(key)) pending.push([value, kept, at, depth + 1])
    }
  }
  return null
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
