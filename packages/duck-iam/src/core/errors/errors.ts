import { createErrorKit, type ErrorKit, type KitError } from '@gentleduck/error'
import { IAM_ERRORS } from './errors.codes'

const kit = createErrorKit('IamError', IAM_ERRORS)

export const IamError = kit.ErrorClass
/** The value above is the class; this is its type, parameterized by code — a real `class` declaration gets
 *  both automatically under one name, a `const` binding does not, so it is declared explicitly here. Every
 *  existing signature in this package that writes `IamError` or `IamError<C>` as a type depends on this. */
export type IamError<C extends IamError.Code = IamError.Code> = KitError<typeof IAM_ERRORS, C>

export const fail = kit.fail
export const hasIamErrorCode = kit.hasErrorCode
export const metaOf = kit.metaOf

/**
 * Whether `err` is an `IamError` of this copy of the package or of another: the ESM and CJS builds each make their own
 * class, and so does another version, so `instanceof` misses them.
 * SECURITY: an `Error`, named `IamError`, with a `code` this registry holds as its own and a `meta` object. A body a
 * request sent is no `Error`, so it cannot pass for one.
 */
function isIamErrorOfAnyCopy(err: unknown): err is IamError {
  if (err instanceof IamError) return true
  if (!(err instanceof Error) || err.name !== 'IamError') return false
  const { code, meta } = err as { code?: unknown; meta?: unknown }
  return typeof code === 'string' && Object.hasOwn(IAM_ERRORS, code) && typeof meta === 'object' && meta !== null
}

/**
 * `err` as an `IamError`: as it stands when it is one, of any copy of the package, and otherwise a new one with `code`
 * and `err` as its `cause`.
 * WARN: the kit's own `asError` keeps only its own class, so another copy's 400 or 404 came back as `code`, often a 500.
 */
export function asIamError<C extends IamError.Code>(error: unknown, code: C, ...args: IamError.Args<C>): IamError {
  return isIamErrorOfAnyCopy(error) ? error : kit.asError(error, code, ...args)
}

/**
 * A copy of `err` with `extra` in its `meta` and `err` as its `cause`, when `err` is an `IamError` of any copy of the
 * package; anything else as it is. The code stays, so a handler that tests for it still matches.
 * NOTE: a copy, never `err` itself: one error object may be thrown, and reported, by many checks. `meta` keeps what
 * `err` had under a key `extra` also names.
 */
export function withIamErrorMeta(err: unknown, extra: object): unknown {
  if (!isIamErrorOfAnyCopy(err)) return err
  // The code is the registry's own (see `isIamErrorOfAnyCopy`); its meta type is not known here.
  const copy = (kit.fail as (code: IamError.Code, meta: object) => IamError)(err.code, { ...extra, ...err.meta })
  copy.cause = err
  return copy
}

// Real function declarations, not `const throwIamError = kit.throwError`: TypeScript's unreachable-code
// analysis does not reliably carry a `never` return type through a const-aliased generic object method
// across files — callers like `readInstant` (shared/assign-options.ts), which rely on the call after this
// one being unreachable to satisfy a non-`never` return type without an explicit `return`, need the
// annotation on a real declaration to trust it.
export function throwIamError<C extends IamError.Code>(code: C, ...args: IamError.Args<C>): never {
  return kit.throwError(code, ...args)
}

/** {@link asIamError}, thrown rather than returned. */
export function rethrowIamError<C extends IamError.Code>(error: unknown, code: C, ...args: IamError.Args<C>): never {
  throw asIamError(error, code, ...args)
}

export namespace IamError {
  export type Code = ErrorKit.Code<typeof IAM_ERRORS>
  export type Meta<C extends IamError.Code> = ErrorKit.Meta<typeof IAM_ERRORS, C>
  export type Error = { [C in Code]: { code: C } & Meta<C> }[Code]
  export type HasRequired<T> = ErrorKit.HasRequired<T>
  export type Faults = ErrorKit.Faults<typeof IAM_ERRORS>
  export type Bare = ErrorKit.Bare<typeof IAM_ERRORS>
  export type Args<C extends IamError.Code> = ErrorKit.Args<typeof IAM_ERRORS, C>
}
