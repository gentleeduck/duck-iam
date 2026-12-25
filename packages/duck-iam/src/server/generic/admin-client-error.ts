import { IAM_ERRORS } from '../../core/errors/errors.codes'

/** The text each 4xx answer carries beside the code. */
const STATUS_TEXT: Readonly<Record<number, string>> = { 400: 'Bad request', 404: 'Not found', 409: 'Conflict' }

/** What an admin router answers for an error {@link iamAdminClientErrorOf} files as the caller's mistake. */
export interface IamAdminClientError {
  readonly status: number
  readonly error: string
  readonly code: string
}

/**
 * The answer for an error an admin write threw, when it is the caller's mistake: an `IamError` whose code the registry
 * files under a 4xx status, such as `IAM_ROLE_NOT_FOUND` (404) or `IAM_SCOPE_INVALID` (400). `undefined` for any other
 * error, which goes to `onError` and answers 500 as before.
 * SECURITY: the status is the registry's for the code, never the error's own `status`, so an error that only claims a
 * 404 stays a 500. Only the code and a status text are answered, never the message or `meta`, which can name a store's
 * internals. Up to 6.0.0 only `IAM_VALIDATION_FAILED` was answered as the caller's, and a grant of a role the store does
 * not hold answered 500, which invites a retry that can never succeed.
 * NOTE: the routers' own, and not exported from `server/generic`.
 */
export function iamAdminClientErrorOf(err: unknown): IamAdminClientError | undefined {
  if (!(err instanceof Error) || err.name !== 'IamError') return undefined
  const code: unknown = Reflect.get(err, 'code')
  if (typeof code !== 'string' || !Object.hasOwn(IAM_ERRORS, code)) return undefined
  const status: number = IAM_ERRORS[code as keyof typeof IAM_ERRORS]
  if (status < 400 || status > 499) return undefined
  return { code, error: STATUS_TEXT[status] ?? 'Request refused', status }
}
