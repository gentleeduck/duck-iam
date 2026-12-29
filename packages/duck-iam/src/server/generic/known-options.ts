import {
  type IamKnownOptions,
  type IamOptionsProblem,
  iamOptionsProblem,
  iamReadOptions,
} from '../../core/config/read-options'
import { throwIamError } from '../../core/errors'

export type { IamKnownOptions }

/** The integrations a setup refusal names. */
type Framework = 'express' | 'hono' | 'nest' | 'next' | 'generic'

/** Where a refusal comes from: `path` is how the detail names the object, `option` the key the refusal names. */
interface IWhere {
  readonly fn: string
  readonly framework: Framework
  readonly path?: string
  readonly option?: string
  /**
   * Whether a method a class or a prototype defines is an option, as a setup's callbacks are. Defaults to `true`: a
   * misspelt `getResourceAttribute()` written as a method is refused like one written as a field. `false` for options
   * that are values, such as a middleware rule, whose class may carry helper methods.
   */
  readonly methodsAreOptions?: boolean
}

/**
 * Refuses options that are not an object, and an option key the setup does not read, naming the nearest one it does.
 * It runs once, when the guard, the middleware or the router is built, and on each `checkIamAccess` call with a named
 * tail, where it allocates nothing for a plain object unless it refuses.
 * SECURITY: a misspelt key, such as `getAttributes` for `getResourceAttributes`, or one borrowed from the sister gate,
 * was ignored, and the default it left in place could allow: with no attributes, a deny that reads them never fires.
 * TypeScript catches such a key only in an object literal written at the call, and JavaScript never. Every key the
 * options hold is checked, own or inherited, enumerable or not, up to `Object.prototype`: read only as own enumerable
 * keys, a misspelt getter or method of a class, or a key `Object.create(defaults)` inherits, was ignored the same way.
 *
 * @throws `IAM_SERVER_OPTION_INVALID` with `reason: 'unknown-option'` and the key as `option`, or with
 *   `reason: 'not-an-object'`.
 */
export function iamAssertKnownOptions(opts: unknown, known: object, where: IWhere): void {
  if (opts === undefined) return
  const problem = iamOptionsProblem(opts, known, { methodsAreOptions: where.methodsAreOptions !== false })
  if (problem !== undefined) refuseOptions(problem, where)
}

/**
 * The options `opts` holds, each key of `known` read once by name into a new plain object, after the refusals of
 * {@link iamAssertKnownOptions}, which it shares.
 * SECURITY: a spread (`{ ...opts }`) sees only own enumerable keys, so options built from a class with getters, or
 * from `Object.create(defaults)`, lost what a getter or the prototype held, and the default left in place could allow.
 * Read once, an option a getter changes between reads cannot pass a check with one value and be used with another,
 * and a change the app makes to `opts` later reaches nothing built from the copy.
 *
 * @throws `IAM_SERVER_OPTION_INVALID`, as {@link iamAssertKnownOptions} does; `undefined` options are refused as
 *   `not-an-object` here, since there is nothing to read.
 */
export function iamReadKnownOptions<T extends object>(opts: unknown, known: IamKnownOptions<T>, where: IWhere): T {
  return iamReadOptions<T>(opts, known, (problem) => refuseOptions(problem, where), {
    methodsAreOptions: where.methodsAreOptions !== false,
  })
}

function refuseOptions(problem: IamOptionsProblem, where: IWhere): never {
  const path = where.path ?? 'opts'
  if (problem.reason === 'not-an-object') {
    throwIamError('IAM_SERVER_OPTION_INVALID', {
      detail: `${path} must be an object of options, got ${problem.got}`,
      fn: where.fn,
      framework: where.framework,
      option: where.option ?? 'opts',
      reason: 'not-an-object',
    })
  }
  const { key, nearest } = problem
  throwIamError('IAM_SERVER_OPTION_INVALID', {
    detail: `${path} has no option ${JSON.stringify(key)}${nearest === undefined ? '' : `; did you mean ${JSON.stringify(nearest)}?`}`,
    fn: where.fn,
    framework: where.framework,
    option: where.option ?? key,
    reason: 'unknown-option',
  })
}

/**
 * Refuses an option that is present and not a boolean.
 * SECURITY: a flag read as `=== true` takes the text `'true'` an env file gives, or `1`, as off, so trust or a check
 * the app meant to turn on stays off without a word; one read as truthy takes `'false'` as on.
 *
 * @throws `IAM_SERVER_OPTION_INVALID` with `reason: 'not-a-boolean'` and the option as `option`.
 */
export function iamAssertBooleanOption(
  value: unknown,
  option: string,
  where: { readonly fn: string; readonly framework: Framework },
): void {
  if (value === undefined || typeof value === 'boolean') return
  const shown = value === null ? 'null' : typeof value === 'string' ? JSON.stringify(value) : `a ${typeof value}`
  throwIamError('IAM_SERVER_OPTION_INVALID', {
    detail: `${option} ${shown}: pass true or false, or leave it out`,
    fn: where.fn,
    framework: where.framework,
    option,
    reason: 'not-a-boolean',
  })
}

/**
 * Refuses an access middleware's `getResourceAttributes` beside a `getResource` of the app's own.
 * SECURITY: the loader is handed the resource the default `getResource` reads from the path. Beside one of the app's
 * own it would load a row the check does not name, or none, without a word.
 *
 * @throws `IAM_SERVER_OPTION_INVALID` with `reason: 'ignored-beside-getResource'`.
 */
export function refuseAttributesBesideResource(framework: 'express' | 'hono'): never {
  return throwIamError('IAM_SERVER_OPTION_INVALID', {
    detail:
      'getResourceAttributes loads the row of the resource the default getResource reads from the path, so it does ' +
      'nothing beside your own: put the attributes in what your getResource answers, or leave getResource out',
    fn: 'iamAccessMiddleware',
    framework,
    option: 'getResourceAttributes',
    reason: 'ignored-beside-getResource',
  })
}
