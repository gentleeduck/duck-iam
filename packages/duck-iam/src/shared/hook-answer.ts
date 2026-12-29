import type { IamEngine } from '../core'
import type { AccessControl, IamRequest } from '../core/types'
import { refuseScopeInEnvironment } from './environment-scope'
import { iamNoticeResourceKeys } from './guard-check'

/**
 * `hook`, answering as `fallback` does when the hook gives no response.
 * SECURITY: a hook typed to return a `Response` can still return nothing from plain JavaScript or through a cast, as
 * one that only logs does. The Hono and Next middleware read that as "nothing to send" and let a refused request reach
 * the route. Awaited, so a hook that is `async` in plain JavaScript is held to the same rule.
 */
export function iamHookOr<TArgs extends unknown[]>(
  hook: (...args: TArgs) => Response,
  fallback: (...args: TArgs) => Response,
): (...args: TArgs) => Promise<Response> {
  return async (...args) => {
    const answer: unknown = await hook(...args)
    // NOTE: not `instanceof Response`, since a framework or a test may answer with a stand-in that is not one.
    return typeof answer === 'object' && answer !== null ? (answer as Response) : fallback(...args)
  }
}

/**
 * `onError`, answering as `fallback` does when it gives no response, or when it throws or rejects. Its own failure is
 * logged, since nothing is left to report it to.
 * SECURITY: an `onError` that threw reached the framework's error handler, which an app's own may echo to the client.
 *
 * @param framework - The integration, named in the log line.
 */
export function iamErrorHookOr<TArgs extends unknown[]>(
  framework: string,
  hook: (err: Error, ...args: TArgs) => Response,
  fallback: (err: Error, ...args: TArgs) => Response,
): (err: Error, ...args: TArgs) => Promise<Response> {
  const answer = iamHookOr(hook, fallback)
  return async (err, ...args) => {
    try {
      return await answer(err, ...args)
    } catch (thrown) {
      logHookFailure(framework, 'onError hook threw - answered with the default 500', thrown)
      return fallback(err, ...args)
    }
  }
}

/**
 * A refusal hook, such as `onDenied` or `onUnauthorized`, answering as `fallback` does when it gives no response. A
 * throw or a rejection goes to `answerError`, as Express's gates send it, and is logged when `answerError` is the
 * package's default, which says nothing of it.
 * SECURITY: a throwing `onDenied` or `onUnauthorized` skipped the package's `onError`, so its message went to the app's
 * own error handler, which may echo it to the client.
 *
 * @param site - The integration and the hook, named in the log line.
 * @param errorIsDefault - Whether `answerError` is the package's default 500.
 */
export function iamRefusalHookOr<TArgs extends unknown[]>(
  site: { readonly framework: string; readonly name: string },
  hook: (...args: TArgs) => Response,
  fallback: (...args: TArgs) => Response,
  answerError: (err: Error, ...args: TArgs) => Promise<Response>,
  errorIsDefault: boolean,
): (...args: TArgs) => Promise<Response> {
  const answer = iamHookOr(hook, fallback)
  return async (...args) => {
    try {
      return await answer(...args)
    } catch (thrown) {
      const err = thrown instanceof Error ? thrown : new Error(String(thrown))
      if (errorIsDefault) logHookFailure(site.framework, `${site.name} hook threw - answered with the default 500`, err)
      return answerError(err, ...args)
    }
  }
}

function logHookFailure(framework: string, message: string, err: unknown): void {
  try {
    console.error(`[@gentleduck/iam:${framework}] ${message}`, err)
  } catch {
    // Nothing is left to report to.
  }
}

/**
 * True for anything `await` treats as a promise, so a hook's answer is awaited only when it is one.
 * NOTE: a copy of the engine's, so the server integrations do not import the engine. Reading `then` can throw, so call
 * it inside a `try`. Generic, so `isThenable(x) ? await x : x` keeps the type of a callback typed as synchronous.
 * PERF: read as a property. Read through `Reflect.get`, it cost Express's `iamGuard` and Hono's over 200 bytes an
 * allowed check, measured with one gate alone in its process. Still one read, and a getter that throws still throws.
 */
export function isThenable<T>(value: T): value is T & PromiseLike<Awaited<T>> {
  if ((typeof value !== 'object' && typeof value !== 'function') || value === null) return false
  const then = (value as { then?: unknown }).then
  return typeof then === 'function'
}

/**
 * Runs `engine.can` once every extractor answer has settled, for a check where one of them answered a promise. It
 * rejects with the first answer that rejects, and the others are handled, as `Promise.all` handles them.
 * NOTE: module-level, and handed `userId` and the answers. Written inside a gate's check callback, the continuation
 * captures `userId`, and V8 then allocates a context on every call of that callback, the synchronous ones included.
 */
export function canOnceSettled<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  userId: string,
  action: TAction,
  resource: IamRequest.IResource<TResource>,
  environment: IamRequest.IEnvironment,
  scope: TScope | undefined,
  /** Whether the resource is one a `getResource` of the app's own answered, and so is checked for stray keys. */
  ownResource = false,
): Promise<boolean> {
  return Promise.all([action, resource, environment, scope]).then(([a, r, e, s]) => {
    refuseScopeInEnvironment(e)
    if (ownResource) iamNoticeResourceKeys(r, 'hono', 'iamAccessMiddleware')
    return engine.can(userId, a, r, e, s)
  })
}

/**
 * Marks a promise an extractor answered as handled, when a later extractor threw before it could be awaited: its
 * rejection would otherwise go unhandled, which stops the process. The error that is reported is the one thrown.
 */
export function ignoreRejection(answer: unknown): void {
  try {
    if (isThenable(answer)) answer.then(undefined, () => undefined)
  } catch {
    // Its `then` cannot be read, so it is no promise.
  }
}
