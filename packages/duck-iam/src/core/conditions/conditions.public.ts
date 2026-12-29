import { ensureEnvNow } from '../engine/engine.libs'
import { assertReadableRequest } from '../evaluate/evaluate.libs'
import type { AccessControl, IamRequest } from '../types'
import { evalConditionGroup } from './conditions'
import { evalCondition } from './conditions.libs'

type Caches = { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> }

/**
 * The request as the engine reads it before any condition: refused when the engine refuses it, and with
 * `environment.now` set to the current epoch ms when it holds none.
 * SECURITY: the condition helpers are public, and a pipeline of an app's own can decide with them. Read as it was handed
 * over, a request with no `now`, or `now: null`, made a deny on `environment.now after ...` read nothing and skip, so an
 * expired link opened, and a bag the engine refuses, such as a `Map`, read as one with no fields. Internal callers
 * import `./conditions` and `./conditions.libs`, which read the request as given, and skip this.
 */
function asTheEngine(request: IamRequest.IAccessRequest): IamRequest.IAccessRequest {
  assertReadableRequest(request)
  return ensureEnvNow(request)
}

/**
 * Evaluates one flat condition against the request, as the engine does.
 * SECURITY: throws instead of returning `false` when the condition cannot be answered (Indeterminate), and for a request
 * the engine refuses. A request with no `environment.now` reads the current time, as the engine's does.
 * @param request - The access request providing field values.
 * @param condition - The condition to evaluate.
 * @param caches - Optional per-Engine regex / path caches; falls back to the module-global ones.
 * @throws `IAM_VALIDATION_FAILED` for a request the engine refuses, and the condition's own `IAM_CONDITION_*` errors.
 */
export function iamEvalCondition(
  request: IamRequest.IAccessRequest,
  condition: AccessControl.ICondition,
  caches?: Caches,
): boolean {
  return evalCondition(asTheEngine(request), condition, caches)
}

/**
 * Evaluates an `all` (AND) / `any` (OR) / `none` (NOR) condition tree against the request, as the engine does.
 * SECURITY: too deep, a non-object, more than one of the three keys, or unknown keys throw
 * `IAM_CONDITION_GROUP_INVALID`; `false` would retire a deny rule. A request the engine refuses throws too, and one
 * with no `environment.now` reads the current time, as the engine's does.
 * @param request - The access request providing field values.
 * @param group - The condition group to evaluate.
 * @param depth - Current recursion depth (internal, do not set).
 * @param caches - Optional per-Engine regex / path caches; falls back to the module-global ones.
 * @throws `IAM_VALIDATION_FAILED` for a request the engine refuses, and the conditions' own `IAM_CONDITION_*` errors.
 */
export function iamEvalConditionGroup(
  request: IamRequest.IAccessRequest,
  group: AccessControl.IConditionGroup,
  depth = 0,
  caches?: Caches,
): boolean {
  return evalConditionGroup(asTheEngine(request), group, depth, caches)
}
