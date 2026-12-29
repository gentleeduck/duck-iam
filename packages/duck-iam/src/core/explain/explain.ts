import { iamSteadyNow } from '../../shared/cache'
import { IAM_RESERVED_REFUSAL_REASON, iamIsReservedRefusal } from '../../shared/reserved'
import { ensureEnvNow } from '../engine/engine.libs'
import {
  assertFailOpenOptIn,
  assertPolicyAsTheEngine,
  assertPolicyCombine,
  assertReadableRequest,
  closePatternBudget,
  firstApplicableOrder,
  isRbacPolicyToOrderLast,
  openPatternBudget,
} from '../evaluate/evaluate.libs'
import type { AccessControl, IamRequest } from '../types'
import { closeTraceBudget, openTraceBudget, tracePolicy } from './explain.libs'
import type { Explain } from './explain.types'
/**
 * Produce a detailed evaluation trace for debugging authorization decisions.
 * NOTE: every policy is traced without short-circuiting; `combine` only decides which trace yields the final decision.
 * WARN: reads `subject.roles` as given, as `iamEvaluate` does: see there.
 *
 * @param defaultEffect Effect when no rule fires inside any policy.
 * @param subjectInfo   Subject metadata (id, roles, scoped roles applied).
 * @param combine       Cross-policy combine strategy (defaults to `'and'`).
 * @param allowFailOpen The engine's opt-in to `defaultEffect: 'allow'`, the boolean `true`; the engine passes its own.
 * @param caches        The engine's regex and path caches, so a trace compiles no pattern its checks have compiled;
 *                      left out, the process-wide ones.
 * @returns A full {@link Explain.IResult} describing every policy trace and the final decision.
 * @throws `IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED` for `defaultEffect: 'allow'` without the opt-in, as the engine and
 *   `iamEvaluate` throw, `IAM_ENGINE_INVALID_CONFIG` for an opt-in that is no boolean, another `defaultEffect` or a
 *   `combine` that is not one of the three, `null` included, `IAM_VALIDATION_FAILED` for a request that a check
 *   refuses, and `IAM_POLICY_COMPILE_FAILED` for a policy that cannot be read or holds text that is not well-formed, as
 *   `iamEvaluate` throws.
 */
export function explainEvaluation(
  policies: AccessControl.IPolicy[],
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect,
  subjectInfo: Explain.ISubjectInfo,
  combine: AccessControl.PolicyCombine = 'and',
  allowFailOpen = false,
  caches?: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> },
): Explain.IResult {
  assertFailOpenOptIn(defaultEffect, allowFailOpen)
  assertPolicyCombine(combine)
  assertReadableRequest(request)
  policies.forEach(assertPolicyAsTheEngine)
  const start = iamSteadyNow()

  // As the engine and `iamEvaluate` read it: a request with no clock gets the current time.
  const evaluated = ensureEnvNow(request)
  // The patterns of the policies one check reads share one budget, as in `evaluate`, and so do those of the policies
  // traced with no vote, on a budget of their own.
  const outer = openPatternBudget()
  const outerTrace = openTraceBudget()
  let policyTraces: Explain.IPolicyTrace[]
  try {
    policyTraces = policies.map((p) => tracePolicy(p, evaluated, defaultEffect, caches))
  } finally {
    closeTraceBudget(outerTrace)
    closePatternBudget(outer)
  }

  let finalEffect: AccessControl.Effect = defaultEffect
  let finalReason = 'No policies configured'
  let finalPolicy: string | undefined
  let finalRule: AccessControl.IRule | undefined

  if (policies.length > 0) {
    const decided = decideFinal(policyTraces, defaultEffect, combine)
    finalEffect = decided.effect
    finalReason = decided.reason
    finalPolicy = decided.policy
    finalRule = decided.rule
  }

  // SECURITY: the reserved refusal token is denied before any policy is consulted, so the summary must say deny even
  // when a wildcard grant would have matched. Calls the decision path's own predicate, never a hand-copy of it.
  const isReservedRefusal = iamIsReservedRefusal(request.action) || iamIsReservedRefusal(request.resource.type)
  if (isReservedRefusal) {
    finalEffect = 'deny'
    finalReason = IAM_RESERVED_REFUSAL_REASON
    finalPolicy = undefined
    finalRule = undefined
  }

  const decision: AccessControl.IDecision = {
    allowed: finalEffect === 'allow',
    effect: finalEffect,
    rule: finalRule,
    policy: finalPolicy,
    reason: finalReason,
    // The same `failure` tag the engine's refusal carries, so a caller branching on it reads one value.
    ...(isReservedRefusal ? { failure: 'input' as const } : {}),
    duration: iamSteadyNow() - start,
    timestamp: Date.now(),
  }

  const summary = buildSummary(decision, policyTraces, subjectInfo, request)

  return {
    decision,
    request: {
      action: request.action,
      resourceType: request.resource.type,
      resourceId: request.resource.id,
      scope: request.scope,
    },
    subject: {
      id: subjectInfo.subjectId,
      roles: subjectInfo.originalRoles,
      scopedRolesApplied: subjectInfo.scopedRolesApplied,
      attributes: request.subject.attributes,
    },
    policies: policyTraces,
    summary,
  }
}

/**
 * Whether a traced policy takes part in the cross-policy combine.
 * NOTE: `tracePolicy` marks it by both of `evaluate`'s NotApplicable tests; on one alone the explanation contradicts the
 * decision.
 */
function traceIsApplicable(trace: Explain.IPolicyTrace): boolean {
  return trace.applicable !== false
}

/** Resolve the final decision across all policy traces under the given combine mode. */
function decideFinal(
  traces: readonly Explain.IPolicyTrace[],
  defaultEffect: AccessControl.Effect,
  combine: AccessControl.PolicyCombine,
): { effect: AccessControl.Effect; reason: string; policy?: string; rule?: AccessControl.IRule } {
  const applicable = traces.filter(traceIsApplicable)
  // 'and' and 'allow-overrides' stop at the first vote that settles it; without one they all agree, and the last is named.
  const settles = combine === 'and' ? 'deny' : 'allow'
  // 'first-applicable': the first trace wins, rule or not. Gating on `decidingRule` would skip a policy that voted its
  // `defaultEffect`, which `evaluate` counts. Same RBAC-last order `evaluate` uses.
  const deciding =
    combine === 'first-applicable'
      ? firstApplicableOrder(applicable, (pt) => isRbacPolicyToOrderLast(pt.policyId, pt.rules))[0]
      : (applicable.find((pt) => pt.result === settles) ?? applicable.at(-1))
  if (deciding === undefined) {
    return {
      effect: defaultEffect,
      reason: `No applicable policy across ${traces.length} policies. Defaulted to ${defaultEffect}`,
    }
  }
  return { effect: deciding.result, reason: deciding.reason, policy: deciding.policyId, rule: deciding.decidingRule }
}

/** Build a human-readable multi-line summary of the evaluation trace. */
function buildSummary(
  decision: AccessControl.IDecision,
  policyTraces: Explain.IPolicyTrace[],
  info: Explain.ISubjectInfo,
  req: IamRequest.IAccessRequest,
): string {
  const verb = decision.allowed ? 'ALLOWED' : 'DENIED'
  const parts: string[] = []

  parts.push(
    `${verb}: "${info.subjectId}" attempting ${req.action} on ${req.resource.type}${req.scope ? ` [scope: ${req.scope}]` : ''}`,
  )

  const roles = [...info.originalRoles]
  if (info.scopedRolesApplied.length > 0) {
    parts.push(`  Roles: [${roles.join(', ')}] + scoped: [${info.scopedRolesApplied.join(', ')}]`)
  } else {
    parts.push(`  Roles: [${roles.join(', ')}]`)
  }

  for (const pt of policyTraces) {
    if (!traceIsApplicable(pt)) {
      parts.push(`  ${pt.policyId}: not applicable to this request`)
      continue
    }
    const matched = pt.rules.filter((r) => r.matched).length
    parts.push(`  ${pt.policyId} [${pt.algorithm}]: ${pt.reason} (${matched}/${pt.rules.length} rules matched)`)
  }

  parts.push(`  Result: ${decision.reason}`)

  return parts.join('\n')
}
