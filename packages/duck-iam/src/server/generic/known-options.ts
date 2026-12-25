import { throwIamError } from '../../core/errors'

/** The integrations a setup refusal names. */
type Framework = 'express' | 'hono' | 'nest' | 'next' | 'generic'

/**
 * The option keys a setup reads, as a record, so the compiler checks it against the options type: a key the type
 * gains and the record lacks, or one the record names and the type lacks, is an error.
 */
export type IamKnownOptions<T> = { readonly [K in keyof Required<T>]: true }

/** Where a refusal comes from: `path` is how the detail names the object, `option` the key the refusal names. */
interface IWhere {
  readonly fn: string
  readonly framework: Framework
  readonly path?: string
  readonly option?: string
}

/**
 * Refuses options that are not an object, and an option key the setup does not read, naming the nearest one it does.
 * It runs once, when the guard, the middleware or the router is built, and on each `checkIamAccess` call with a named
 * tail, where it allocates nothing unless it refuses.
 * SECURITY: a misspelt key, such as `getAttributes` for `getResourceAttributes`, or one borrowed from the sister gate,
 * was ignored, and the default it left in place could allow: with no attributes, a deny that reads them never fires.
 * TypeScript catches such a key only in an object literal written at the call, and JavaScript never.
 *
 * @throws `IAM_SERVER_OPTION_INVALID` with `reason: 'unknown-option'` and the key as `option`, or with
 *   `reason: 'not-an-object'`.
 */
export function iamAssertKnownOptions(opts: unknown, known: object, where: IWhere): void {
  if (opts === undefined) return
  const path = where.path ?? 'opts'
  if (opts === null || typeof opts !== 'object' || Array.isArray(opts)) {
    throwIamError('IAM_SERVER_OPTION_INVALID', {
      detail: `${path} must be an object of options, got ${opts === null ? 'null' : Array.isArray(opts) ? 'an array' : `a ${typeof opts}`}`,
      fn: where.fn,
      framework: where.framework,
      option: where.option ?? 'opts',
      reason: 'not-an-object',
    })
  }
  // A `for...in` with an own-key test, not `Object.keys`, so a call that passes allocates nothing: `checkIamAccess` runs
  // this on every call.
  for (const key in opts) {
    if (!Object.hasOwn(opts, key) || Object.hasOwn(known, key)) continue
    const nearest = nearestKey(key, Object.keys(known))
    throwIamError('IAM_SERVER_OPTION_INVALID', {
      detail: `${path} has no option ${JSON.stringify(key)}${nearest === undefined ? '' : `; did you mean ${JSON.stringify(nearest)}?`}`,
      fn: where.fn,
      framework: where.framework,
      option: where.option ?? key,
      reason: 'unknown-option',
    })
  }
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
