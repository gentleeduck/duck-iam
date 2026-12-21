import { throwIamError } from '../errors'
import type { AccessControl, IamRequest } from '../types'
import { evaluate, evaluatePolicy, evaluatePolicyFast, type IEvalSignals, type IVoteSource } from './evaluate'
import { assertReadablePolicy, assertReadableRequest } from './evaluate.libs'

type Caches = { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> }

/**
 * SECURITY: the evaluator is public, so all three entry points enforce the engine's `allowFailOpen` opt-in, and refuse
 * the requests and the policies it refuses; `fail-open-optin-parity.test.ts` pins them together. Internal callers import
 * `./evaluate` and skip this.
 */
function assertAsTheEngine(
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect,
  allowFailOpen: boolean,
): void {
  if (defaultEffect === 'allow' && !allowFailOpen) {
    throwIamError('IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED')
  }
  assertReadableRequest(request)
}

/**
 * {@link evaluate} with the `defaultEffect: 'allow'` opt-in the engine also requires.
 * Throws for a policy or a request that cannot be read, where the engine would deny.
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
  assertAsTheEngine(request, defaultEffect, allowFailOpen)
  policies.forEach(assertReadablePolicy)
  return evaluate(policies, request, defaultEffect, combine, onPolicyError, signals, caches)
}

/** {@link evaluatePolicy} with the opt-in and the checks of {@link iamEvaluate}. */
export function iamEvaluatePolicy(
  policy: AccessControl.IPolicy,
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect = 'deny',
  caches?: Caches,
  onRuleError?: AccessControl.PolicyErrorHandler,
  allowFailOpen = false,
): AccessControl.IDecision {
  assertAsTheEngine(request, defaultEffect, allowFailOpen)
  assertReadablePolicy(policy)
  return evaluatePolicy(policy, request, defaultEffect, caches, onRuleError)
}

/** {@link evaluatePolicyFast} with the opt-in and the checks of {@link iamEvaluate}. */
export function iamEvaluatePolicyFast(
  policy: AccessControl.IPolicy,
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect = 'deny',
  caches?: Caches,
  voteSource?: IVoteSource,
  onRuleError?: AccessControl.PolicyErrorHandler,
  allowFailOpen = false,
): boolean | null {
  assertAsTheEngine(request, defaultEffect, allowFailOpen)
  assertReadablePolicy(policy)
  return evaluatePolicyFast(policy, request, defaultEffect, caches, voteSource, onRuleError)
}
