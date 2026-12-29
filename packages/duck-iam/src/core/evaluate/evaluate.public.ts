import { IAM_RESERVED_REFUSAL_REASON, iamIsReservedRefusal } from '../../shared/reserved'
import { ensureEnvNow } from '../engine/engine.libs'
import type { AccessControl, IamRequest } from '../types'
import { evaluate, evaluatePolicy, evaluatePolicyFast, type IEvalSignals, type IVoteSource } from './evaluate'
import {
  assertErrorHook,
  assertFailOpenOptIn,
  assertPolicyAsTheEngine,
  assertPolicyCombine,
  assertReadableRequest,
  buildPolicyIndex,
} from './evaluate.libs'
import type { Evaluate } from './evaluate.types'

type Caches = { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> }

/**
 * The request as the engine would evaluate it, or `undefined` when the engine would deny it before any policy.
 * SECURITY: the evaluator is public, so all three entry points enforce the engine's `allowFailOpen` opt-in, refuse the
 * requests it refuses, deny the reserved refusal token it denies and default `environment.now` with its own helper.
 * Without the token check a `'*'` grant allowed `GET /posts/../admin`, which `iamDefaultResource` maps to the token;
 * without the clock a deny on `environment.now` read nothing and was skipped. `fail-open-optin-parity.test.ts` and
 * `public-evaluator-input-parity.test.ts` pin them together. Internal callers import `./evaluate` and skip this.
 */
function asTheEngine(
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect,
  allowFailOpen: boolean,
): IamRequest.IAccessRequest | undefined {
  assertFailOpenOptIn(defaultEffect, allowFailOpen)
  assertReadableRequest(request)
  if (iamIsReservedRefusal(request.action) || iamIsReservedRefusal(request.resource.type)) return undefined
  return ensureEnvNow(request)
}

/** The deny the engine answers for the reserved refusal token. */
function reservedRefusal(): AccessControl.IDecision {
  return {
    allowed: false,
    duration: 0,
    effect: 'deny',
    failure: 'input',
    reason: IAM_RESERVED_REFUSAL_REASON,
    timestamp: Date.now(),
  }
}

/**
 * {@link evaluate} with the `defaultEffect: 'allow'` opt-in the engine also requires.
 * Throws for a policy or a request that cannot be read, where the engine would deny, and `IAM_ENGINE_INVALID_CONFIG`
 * for a `combine` the engine's constructor refuses, `null` included, or an `onPolicyError` that is no function.
 * WARN: reads `subject.roles` as given and ignores `subject.scopedRoles`. It neither walks `inherits` nor merges the
 * roles held at the request's scope, as the engine does before it evaluates, so a deny that targets a role held only
 * at a scope, or only inherited, is not seen. Pass the roles the subject holds for that scope, as
 * `engine.getEffectiveRoles(id, scope)` gives them. The same goes for {@link iamEvaluatePolicy} and
 * {@link iamEvaluatePolicyFast}.
 */
export function iamEvaluate(
  policies: AccessControl.IPolicy[],
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect = 'deny',
  combine: AccessControl.PolicyCombine = 'and',
  onPolicyError?: AccessControl.PolicyErrorHandler,
  signals?: IEvalSignals,
  caches?: Caches,
  allowFailOpen = false,
): AccessControl.IDecision {
  assertPolicyCombine(combine)
  assertErrorHook('onPolicyError', onPolicyError)
  const req = asTheEngine(request, defaultEffect, allowFailOpen)
  if (req === undefined) return reservedRefusal()
  policies.forEach(assertPolicyAsTheEngine)
  return evaluate(policies, req, defaultEffect, combine, onPolicyError, signals, caches)
}

/** {@link evaluatePolicy} with the opt-in and the checks of {@link iamEvaluate}, and the roles read as it reads them. */
export function iamEvaluatePolicy(
  policy: AccessControl.IPolicy,
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect = 'deny',
  caches?: Caches,
  onRuleError?: AccessControl.PolicyErrorHandler,
  allowFailOpen = false,
): AccessControl.IDecision {
  assertErrorHook('onRuleError', onRuleError)
  const req = asTheEngine(request, defaultEffect, allowFailOpen)
  if (req === undefined) return reservedRefusal()
  assertPolicyAsTheEngine(policy)
  return evaluatePolicy(policy, req, defaultEffect, caches, onRuleError)
}

/**
 * {@link evaluatePolicyFast} with the opt-in and the checks of {@link iamEvaluate}, and the roles read as it reads them.
 * The reserved token is `false`.
 */
export function iamEvaluatePolicyFast(
  policy: AccessControl.IPolicy,
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect = 'deny',
  caches?: Caches,
  voteSource?: IVoteSource,
  onRuleError?: AccessControl.PolicyErrorHandler,
  allowFailOpen = false,
): boolean | null {
  assertErrorHook('onRuleError', onRuleError)
  const req = asTheEngine(request, defaultEffect, allowFailOpen)
  if (req === undefined) {
    if (voteSource) voteSource.fromDefault = false
    return false
  }
  assertPolicyAsTheEngine(policy)
  return evaluatePolicyFast(policy, req, defaultEffect, caches, voteSource, onRuleError)
}

/**
 * The rule index the fast path builds for a policy, for the caller to read. A new one each call: the fast path keeps
 * its own, so nothing done to this one changes what it answers.
 */
export function iamIndexPolicy(policy: AccessControl.IPolicy): Evaluate.IPolicyRuleIndex {
  return buildPolicyIndex(policy)
}
