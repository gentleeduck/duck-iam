// Hook helpers: a user callback's throw never escapes the call site. `console.error` can throw too
// (closed stdout, broken pipe), so the diagnostic write is wrapped as well.

import { iamSteadyNow } from '../../shared/cache'
import type { AccessControl, IamRequest } from '../types'
import type { IamEngineTypes } from './engine.types'

/** True for anything `await` treats as a promise. Reading `then` can throw, so call it inside a `try`. */
export function isThenable(value: unknown): value is PromiseLike<unknown> {
  if ((typeof value !== 'object' && typeof value !== 'function') || value === null) return false
  return typeof Reflect.get(value, 'then') === 'function'
}

/**
 * The `then` of `value`, read once, when it is a function: what `await` would adopt `value` by. Reading it can throw,
 * so call it inside a `try`.
 */
export function thenOf(value: unknown): ((onFulfilled: unknown, onRejected: unknown) => unknown) | undefined {
  if ((typeof value !== 'object' && typeof value !== 'function') || value === null) return undefined
  const then: unknown = Reflect.get(value, 'then')
  return typeof then === 'function' ? (then as (onFulfilled: unknown, onRejected: unknown) => unknown) : undefined
}

/**
 * What `value` settles to, boxed, by the `then` read from it once.
 * SECURITY: `await` and `Promise.resolve` read `then` again, and a native promise's `constructor` too. A value whose
 * `then` appeared only on that second read was adopted past the timeout and never settled, and a `constructor` getter
 * that threw escaped the hook wrapper. The box keeps a value that is itself a thenable from being adopted either.
 */
export function settledBox<T>(
  value: unknown,
  then: (onFulfilled: unknown, onRejected: unknown) => unknown,
): Promise<{ readonly value: T }> {
  return new Promise((resolve, reject) => {
    try {
      Reflect.apply(then, value, [(settled: T) => resolve({ value: settled }), reject])
    } catch (err) {
      reject(err)
    }
  })
}

/** `IConfig.hookTimeoutMs` when unset. */
export const DEFAULT_HOOK_TIMEOUT_MS = 5_000

/**
 * One deadline for the hooks of a call that runs many, as a `permissions()` batch does: set by the first hook it waits
 * on, `hookTimeoutMs` later. See {@link safeHookCall}.
 */
export interface IHookBudget {
  endsAt: number | undefined
}

/**
 * Runs a user hook and swallows any throw: the decision is already made, and a hook must not turn it into an error.
 * A returned promise is awaited for at most `timeoutMs` (`0` waits indefinitely); a sync return is not timed. With a
 * `budget`, `timeoutMs` is for every hook of the call in all: a hook called once it has run out is not waited on.
 * SECURITY: a batch waited `timeoutMs` once per check and hook, so a stalled sink held one request of 1,024 checks for
 * hours. Each hook is still called, and a throw or a rejection of one not waited on is still logged.
 */
export async function safeHookCall(
  fn: () => unknown,
  hookName: string,
  timeoutMs = 0,
  budget?: IHookBudget,
): Promise<void> {
  let settled: Promise<true>
  try {
    const returned = fn()
    const then = thenOf(returned)
    if (then === undefined) return
    // See settledBox: by the `then` read once, never by what `Promise.resolve` reads again.
    settled = settledBox(returned, then).then(
      () => true,
      (err: unknown) => {
        logHookThrow(hookName, err)
        return true
      },
    )
  } catch (err) {
    logHookThrow(hookName, err)
    return
  }
  if (timeoutMs <= 0) {
    await settled
    return
  }
  let waitMs = timeoutMs
  if (budget !== undefined) {
    const now = iamSteadyNow()
    budget.endsAt ??= now + timeoutMs
    waitMs = budget.endsAt - now
    // Spent: the hook runs on, and what it rejects with is logged as it settles.
    if (waitMs <= 0) return
  }
  let timer: ReturnType<typeof setTimeout> | undefined
  const expired = new Promise<false>((resolve) => {
    timer = setTimeout(() => resolve(false), waitMs)
  })
  const inTime = await Promise.race([settled, expired])
  clearTimeout(timer)
  if (!inTime) logHookTimeout(hookName, timeoutMs)
}

function logHookThrow(hookName: string, err: unknown): void {
  try {
    console.error(`[@gentleduck/iam:engine] ${hookName} hook threw - swallowed to preserve decision`, err)
  } catch {
    /* last-resort: give up logging; decision is more important than diagnostics */
  }
}

function logHookTimeout(hookName: string, timeoutMs: number): void {
  try {
    console.error(
      `[@gentleduck/iam:engine] ${hookName} hook did not settle within ${timeoutMs}ms (hookTimeoutMs) - ` +
        'stopped waiting for it; the call it belongs to has continued and the hook is still running',
    )
  } catch {
    /* last-resort: give up logging */
  }
}

/** The `onPolicyError` hooks that threw at a report site of the engine, so each is logged once. */
const policyHooksThatThrew = new WeakSet<object>()

/**
 * Reports `err` to `onPolicyError`, called as a method of `hooks`, so a hook of a class instance keeps `this`. A hook
 * that throws is logged once, as the evaluator logs one, and the throw goes no further: the report decides nothing.
 * @returns Whether a hook was wired, so the caller can log `err` itself when none is.
 */
export function reportToPolicyHook(
  hooks: Pick<IamEngineTypes.IHooks, 'onPolicyError'>,
  err: Error,
  id: string,
): boolean {
  const hook = hooks.onPolicyError
  if (typeof hook !== 'function') return false
  try {
    Reflect.apply(hook, hooks, [err, id])
  } catch (hookErr) {
    if (policyHooksThatThrew.has(hook)) return true
    policyHooksThatThrew.add(hook)
    try {
      console.error(
        '[@gentleduck/iam:engine] onPolicyError hook threw - swallowed to preserve the decision. This is reported ' +
          'once per hook; the hook is still broken.',
        hookErr,
      )
    } catch {
      /* last-resort: give up logging */
    }
  }
  return true
}

/**
 * Reports one evaluation to `onMetrics`, if set; `t0` is `iamSteadyNow()` from before evaluation began.
 * NOTE: `failOpen` is separate from `allowed` so an allow from an unreachable adapter is never read as a policy allow.
 */
export function emitMetrics<TAction extends string, TResource extends string, TScope extends string>(
  hooks: IamEngineTypes.IHooks<TAction, TResource, TScope>,
  req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
  allowed: boolean,
  t0: number,
  failOpen: boolean,
  mode: AccessControl.Mode,
): void {
  const hook = hooks.onMetrics
  if (!hook) return
  try {
    // A check refused for its resource is reported too, so a resource that is no object, or a type that is no text,
    // reads as `''`.
    const resource: unknown = req.resource
    const type = resource !== null && typeof resource === 'object' ? (resource as { type?: unknown }).type : undefined
    // As a method of `hooks`, so a hook of a class instance keeps `this`.
    Reflect.apply(hook, hooks, [
      {
        subjectId: req.subject.id,
        action: req.action,
        resource: (typeof type === 'string' ? type : '') as TResource,
        allowed,
        durationMs: iamSteadyNow() - t0,
        mode,
        failOpen,
      },
    ])
  } catch (err) {
    logHookThrow('onMetrics', err)
  }
}
