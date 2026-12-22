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
 * True for anything `await` treats as a promise, so a hook's answer is awaited only when it is one.
 * NOTE: a copy of the engine's, so the server integrations do not import the engine. Reading `then` can throw, so call
 * it inside a `try`. Generic, so `isThenable(x) ? await x : x` keeps the type of a callback typed as synchronous.
 */
export function isThenable<T>(value: T): value is T & PromiseLike<Awaited<T>> {
  if ((typeof value !== 'object' && typeof value !== 'function') || value === null) return false
  return typeof Reflect.get(value, 'then') === 'function'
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
