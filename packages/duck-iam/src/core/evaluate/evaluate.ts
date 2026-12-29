/** biome-ignore-all lint/style/noNonNullAssertion: hot-path index iteration is guarded by `i < arr.length`. */

// NOTE: the clock a decision's `duration` is read on. Next 14.0 to 14.1.2 runs middleware with no `performance` global,
// where `performance.now()` threw, so every check in development mode was denied.
import { iamSteadyNow } from '../../shared/cache'
import { evalConditionGroup } from '../conditions/conditions'
import { throwIamError } from '../errors'
import { withIamErrorMeta } from '../errors/errors'
import { toErrorText } from '../errors/normalize'
import { IAM_RBAC_POLICY_ID } from '../rbac/rbac'
import { grantOriginOf } from '../rbac/rbac.libs'
import { matchesAction, matchesResource } from '../resolve'
import type { AccessControl, IamRequest } from '../types'
import {
  chargePatternSteps,
  closePatternBudget,
  combiners,
  firstApplicableOrder,
  heldGrantHasPattern,
  heldGrantsBudgetError,
  heldGrantsRefusal,
  indexedPolicy,
  isAlgorithm,
  isRbacPolicyToOrderLast,
  isRuleEffect,
  openPatternBudget,
  patternsNeedInterpreter,
  policyApplies,
  policyHasDenyRule,
  policyPatternSteps,
  ranksByPriority,
  refuseUnreadableTargets,
  ruleApplies,
  rulePriority,
  ruleTargetsMatch,
  safeErrorReport,
  targetsProblem,
} from './evaluate.libs'
import type { Evaluate } from './evaluate.types'

/** Action+resource shape only, no conditions: `ruleTargetsMatch` inlined for the indexed hot path. */
function candidateShapeMatches(entry: Evaluate.IIndexedRule, action: string, resType: string): boolean {
  // PERF: `entry.actions.has` is the exact-literal fast path; a wildcard entry still runs `matchesAction`.
  if (!entry.actions.has(action)) {
    let ok = false
    for (const a of entry.rule.actions) {
      if (matchesAction(a, action)) {
        ok = true
        break
      }
    }
    if (!ok) return false
  }

  // Resource - always verified; a wildcard entry never skips this check.
  for (const r of entry.rule.resources) {
    if (matchesResource(r, resType)) return true
  }
  return false
}

/** The NotApplicable decision shape both target checks in {@link evaluatePolicy} return, differing only in `reason`. */
function notApplicable(
  policy: AccessControl.IPolicy,
  defaultEffect: AccessControl.Effect,
  start: number,
  reason: string,
): AccessControl.IDecision {
  return {
    allowed: defaultEffect === 'allow',
    effect: defaultEffect,
    policy: policy.id,
    reason,
    duration: iamSteadyNow() - start,
    timestamp: Date.now(),
    applicable: false,
  }
}

/**
 * Evaluates one policy: targets first, then the matching rules under the policy's combining algorithm.
 * @param policy - The policy to evaluate.
 * @param request - The access request to evaluate against.
 * @param defaultEffect - Effect to use when no rule matches.
 * @param caches - Optional per-Engine regex / path caches; falls back to the module-global ones.
 * @param onRuleError - Reports a rule that threw and abstained; see `rulesAbstainOnThrow`.
 * @returns An {@link AccessControl.IDecision} with the evaluation result.
 */
export function evaluatePolicy(
  policy: AccessControl.IPolicy,
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect = 'deny',
  caches?: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> },
  onRuleError?: AccessControl.PolicyErrorHandler,
): AccessControl.IDecision {
  const start = iamSteadyNow()

  if (!policyApplies(policy, request)) {
    // NotApplicable: the cross-policy combine skips it rather than folding in a `defaultEffect` vote.
    return notApplicable(policy, defaultEffect, start, `Policy "${policy.id}" targets do not match. Not applicable.`)
  }

  // Also NotApplicable when no rule's shape matches: a policy about `update` has nothing to say about `read`,
  // even when its `targets` were silent.
  if (!policy.rules.some((rule) => ruleTargetsMatch(rule, request))) {
    return notApplicable(
      policy,
      defaultEffect,
      start,
      `Policy "${policy.id}" has no rule for this action/resource. Not applicable.`,
    )
  }

  // SECURITY: before any pattern runs, and first after the NotApplicable tests, so `explain()` charges the policies
  // `evaluate` charges, in the same order.
  chargePatternSteps(policy)
  // SECURITY: the roles' policy is charged for the grants the check holds, as the compiled table charges them. Past the
  // budget each of its rules with a pattern abstains, which can only lose access; see `heldGrantsRefusal`.
  const heldOverBudget = heldGrantsOverBudget(policy, request, caches, onRuleError)

  // SECURITY: targets it cannot read are Indeterminate, after the NotApplicable tests; see `targetsProblem`.
  refuseUnreadableTargets(policy)

  // SECURITY: a non-finite priority is Indeterminate under the two ranking algorithms. Checked at policy level,
  // after the NotApplicable tests, so the fast path and the interpreter refuse the same requests.
  if (ranksByPriority(policy.algorithm) && policy.rules.some((rule) => !Number.isFinite(rule.priority))) {
    throwIamError('IAM_EVALUATE_RULE_PRIORITY_INVALID', { policyId: policy.id })
  }

  const matched: Array<{ rule: AccessControl.IRule; effect: AccessControl.Effect }> = []

  /**
   * A throwing rule abstains only in the allow-only RBAC union, whose rules are independent per-role grants.
   * SECURITY: skipping one there can only lose access; anywhere else it would disagree with the compiled table.
   */
  const rulesAbstainOnThrow = policy.id === IAM_RBAC_POLICY_ID && !policyHasDenyRule(policy)

  const rules = policy.rules
  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i]!
    if (heldOverBudget && heldGrantHasPattern(policy, i)) continue
    let applies: boolean
    try {
      applies = ruleApplies(rule, request, caches)
    } catch (err) {
      if (!rulesAbstainOnThrow) throw err
      // The role is named, as the table names it, so the permission to fix can be found among many roles.
      const origin = grantOriginOf(rule)
      safeErrorReport(onRuleError, origin === undefined ? err : withIamErrorMeta(err, origin), policy)
      continue
    }
    if (applies) {
      // SECURITY: an unrecognised effect is Indeterminate, not an abstention. Under `deny-overrides` a mistyped
      // deny votes for neither arm, so a sibling allow wins and the deny is silently lost.
      if (!isRuleEffect(rule.effect)) {
        throwIamError('IAM_EVALUATE_RULE_EFFECT_UNKNOWN', { policyId: policy.id, ruleId: rule.id, effect: rule.effect })
      }
      matched.push({ rule, effect: rule.effect })
    }
  }

  // SECURITY: Indeterminate rather than a verdict, as on the fast path.
  if (!isAlgorithm(policy.algorithm)) {
    throwIamError('IAM_EVALUATE_ALGORITHM_UNKNOWN', { policyId: policy.id, algorithm: toErrorText(policy.algorithm) })
  }
  const result = combiners[policy.algorithm](matched, defaultEffect)

  return {
    allowed: result.effect === 'allow',
    effect: result.effect,
    rule: result.rule,
    policy: policy.id,
    reason: result.reason,
    duration: iamSteadyNow() - start,
    timestamp: Date.now(),
  }
}

/**
 * Whether `policy` is the roles' policy and the patterns of the grants the check holds would take it past the budget,
 * reported once to `onRuleError` when they would. Charges them when not. See `heldGrantsRefusal`.
 * PERF: a policy with no pattern, or another policy, costs a comparison or two.
 */
function heldGrantsOverBudget(
  policy: AccessControl.IPolicy,
  request: IamRequest.IAccessRequest,
  caches: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> } | undefined,
  onRuleError: AccessControl.PolicyErrorHandler | undefined,
): boolean {
  if (policy.id !== IAM_RBAC_POLICY_ID || policyPatternSteps(policy) === 0) return false
  if (!isRbacPolicyToOrderLast(policy.id, policy.rules)) return false
  const refused = heldGrantsRefusal(policy, request, caches)
  if (refused === undefined) return false
  safeErrorReport(onRuleError, heldGrantsBudgetError(refused), policy)
  return true
}

/**
 * Whether an allow came from `defaultEffect` rather than from a rule of an applicable policy.
 * That is the condition {@link IEvalSignals.failOpen} reports, and it is not visible from `allowed` alone.
 */
function allowedByDefaultEffect(decision: AccessControl.IDecision): boolean {
  return decision.allowed && decision.rule === undefined && decision.applicable !== false
}

/**
 * Whether a policy of `policies` from `from` on allows by one of its rules. Read only to say whether an allow under
 * `allow-overrides` rests on the fallback, so a policy that throws is reported to no one, and counts as no such allow.
 * PERF: run only when signals are asked for and the first allow came from the fallback.
 */
function laterAllowsByRule(
  policies: readonly AccessControl.IPolicy[],
  from: number,
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect,
  caches: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> } | undefined,
): boolean {
  for (let i = from; i < policies.length; i++) {
    try {
      const decision = evaluatePolicy(policies[i]!, request, defaultEffect, caches)
      if (decision.allowed && decision.rule !== undefined && decision.applicable !== false) return true
    } catch {
      // Indeterminate, which is no allow by a rule.
    }
  }
  return false
}

/** The cross-policy fallback decision {@link evaluate} returns when nothing decided; only `reason` varies by caller. */
function defaultDecision(
  defaultEffect: AccessControl.Effect,
  start: number,
  reason: string,
  signals?: IEvalSignals,
): AccessControl.IDecision {
  const allowed = defaultEffect === 'allow'
  if (signals && allowed) signals.failOpen = true
  return {
    allowed,
    effect: defaultEffect,
    reason,
    duration: iamSteadyNow() - start,
    timestamp: Date.now(),
  }
}

/**
 * Combine decisions across multiple policies per `combine` (`'and'` | `'allow-overrides'` | `'first-applicable'`).
 *
 * @param policies - All policies to evaluate.
 * @param request - The access request.
 * @param defaultEffect - Effect when no rule fires within a policy.
 * @param combine - Cross-policy combine strategy.
 * @param onPolicyError - Invoked when a single policy throws; the offender is Indeterminate, never NotApplicable.
 * @param signals - Optional {@link IEvalSignals} out-parameter; `failOpen` is set on a default-effect allow.
 * @param caches - Optional per-Engine regex / path caches; falls back to the module-global ones.
 * @returns The merged {@link AccessControl.IDecision} across all policies.
 * SECURITY: the literal `matches` patterns of the policies one check reads share one budget, as `chargePatternSteps`
 * says; a policy that would go past it is Indeterminate.
 */
export function evaluate(
  policies: AccessControl.IPolicy[],
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect = 'deny',
  combine: AccessControl.PolicyCombine = 'and',
  onPolicyError?: AccessControl.PolicyErrorHandler,
  signals?: IEvalSignals,
  caches?: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> },
): AccessControl.IDecision {
  const outer = openPatternBudget()
  try {
    return evaluateAll(policies, request, defaultEffect, combine, onPolicyError, signals, caches)
  } finally {
    closePatternBudget(outer)
  }
}

/** {@link evaluate}, inside the pattern budget of one check. */
function evaluateAll(
  policies: AccessControl.IPolicy[],
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect,
  combine: AccessControl.PolicyCombine,
  onPolicyError: AccessControl.PolicyErrorHandler | undefined,
  signals: IEvalSignals | undefined,
  caches: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> } | undefined,
): AccessControl.IDecision {
  const start = iamSteadyNow()

  if (policies.length === 0) {
    return defaultDecision(defaultEffect, start, 'No policies configured', signals)
  }

  /**
   * Evaluates one policy; a throw is Indeterminate, never NotApplicable, so a forced throw cannot delete a vote.
   * SECURITY: a deny-bearing policy votes deny; an allow-only one votes `defaultEffect` and stays applicable.
   */
  const safeEval = (policy: AccessControl.IPolicy): AccessControl.IDecision => {
    try {
      return evaluatePolicy(policy, request, defaultEffect, caches, onPolicyError)
    } catch (err) {
      safeErrorReport(onPolicyError, err, policy)
      // The policy is named, as `explain()` names it, so a deny it cast can be traced to it.
      if (policyHasDenyRule(policy)) {
        return {
          allowed: false,
          effect: 'deny',
          policy: policy.id,
          reason: 'Policy evaluation error - denied (indeterminate)',
          duration: 0,
          timestamp: Date.now(),
        }
      }
      return {
        allowed: defaultEffect === 'allow',
        effect: defaultEffect,
        policy: policy.id,
        reason: `Policy evaluation error - defaulted to ${defaultEffect} (indeterminate)`,
        duration: 0,
        timestamp: Date.now(),
      }
    }
  }

  if (combine === 'and') {
    let lastAllow: AccessControl.IDecision | null = null
    let defaultSourced = false
    for (const policy of policies) {
      const decision = safeEval(policy)
      if (decision.applicable === false) continue
      if (!decision.allowed) return { ...decision, duration: iamSteadyNow() - start }
      if (allowedByDefaultEffect(decision)) defaultSourced = true
      lastAllow = decision
    }
    if (lastAllow === null) {
      return defaultDecision(defaultEffect, start, `No policy applicable. Defaulted to ${defaultEffect}`, signals)
    }
    // Every applicable policy contributed, so one that allowed only through `defaultEffect` is the `failOpen` shape.
    if (signals && defaultSourced) signals.failOpen = true
    return { ...lastAllow, duration: iamSteadyNow() - start }
  }

  if (combine === 'allow-overrides') {
    let lastDeny: AccessControl.IDecision | null = null
    for (let i = 0; i < policies.length; i++) {
      const decision = safeEval(policies[i]!)
      if (decision.applicable === false) continue
      if (decision.allowed) {
        // An allow by a rule decides whatever the fallback says, so the verdict rests on the fallback only when no
        // policy after this one allows by a rule. Those are read only to say so, and report nothing.
        if (signals && allowedByDefaultEffect(decision)) {
          if (!laterAllowsByRule(policies, i + 1, request, defaultEffect, caches)) signals.failOpen = true
        }
        return { ...decision, duration: iamSteadyNow() - start }
      }
      lastDeny = decision
    }
    if (lastDeny === null) {
      return defaultDecision(defaultEffect, start, `No policy applicable. Defaulted to ${defaultEffect}`, signals)
    }
    return { ...lastDeny, duration: iamSteadyNow() - start }
  }

  // XACML `first-applicable`: the first result that is not NotApplicable wins, whether or not it names a rule.
  // NOTE: a default-effect vote and `safeEval`'s Indeterminate deny both carry no rule, so only `applicable` counts.
  // The synthetic RBAC policy goes last so it cannot pre-empt a policy the operator wrote; one under its id that holds a
  // deny is not that policy, and keeps its place.
  for (const policy of firstApplicableOrder(policies, (p) => isRbacPolicyToOrderLast(p.id, p.rules))) {
    const decision = safeEval(policy)
    if (decision.applicable === false) continue
    if (signals && allowedByDefaultEffect(decision)) signals.failOpen = true
    return { ...decision, duration: iamSteadyNow() - start }
  }
  return defaultDecision(defaultEffect, start, `No policy was applicable. Defaulted to ${defaultEffect}`, signals)
}

/**
 * Per-policy out-parameter: `true` when the vote came from the `defaultEffect` fallback rather than from a rule.
 * The boolean return cannot carry it, and {@link IEvalSignals.failOpen} needs it. Callers reuse one object per loop.
 */
export interface IVoteSource {
  fromDefault: boolean
}

/**
 * Fast (production-mode) single-policy evaluation against the policy's cached rule index.
 *
 * @param policy - The policy to evaluate.
 * @param request - The access request.
 * @param defaultEffect - Effect to use when no rule matches.
 * @param caches - Optional per-Engine regex / path caches; falls back to the module-global ones.
 * @param voteSource - Optional {@link IVoteSource}; reset on entry, set when the vote is the `defaultEffect` fallback.
 * @param onRuleError - Forwarded to {@link evaluatePolicy} when the policy is handed over.
 * @returns `true` / `false` for an applicable allow / deny, `null` when NotApplicable.
 */
export function evaluatePolicyFast(
  policy: AccessControl.IPolicy,
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect = 'deny',
  caches?: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> },
  voteSource?: IVoteSource,
  onRuleError?: AccessControl.PolicyErrorHandler,
): boolean | null {
  if (voteSource) voteSource.fromDefault = false

  // PERF: `policyApplies` inlined.
  const targets = policy.targets
  if (targets) {
    if (targets.actions?.length && !targets.actions.some((a) => matchesAction(a, request.action))) return null
    if (targets.resources?.length && !targets.resources.some((r) => matchesResource(r, request.resource.type))) {
      return null
    }
    if (targets.roles?.length) {
      const subjectRoles = Array.isArray(request.subject.roles) ? request.subject.roles : []
      if (!targets.roles.some((role) => subjectRoles.includes(role))) return null
    }
    // SECURITY: targets it cannot read go to the interpreter, which is NotApplicable or Indeterminate as it decides.
    if (targetsProblem(policy) !== undefined) {
      const decision = evaluatePolicy(policy, request, defaultEffect, caches, onRuleError)
      return decision.applicable === false ? null : decision.allowed
    }
  }

  // SECURITY: an unknown algorithm throws (Indeterminate) instead of falling through to the first-match scan,
  // which would let this path allow what the interpreter denies. Mirror the interpreter's NotApplicable test first.
  if (!isAlgorithm(policy.algorithm)) {
    if (!policy.rules.some((rule) => ruleTargetsMatch(rule, request))) return null
    throwIamError('IAM_EVALUATE_ALGORITHM_UNKNOWN', { policyId: policy.id, algorithm: toErrorText(policy.algorithm) })
  }

  if (ranksByPriority(policy.algorithm) && policy.rules.some((rule) => !Number.isFinite(rule.priority))) {
    if (!policy.rules.some((rule) => ruleTargetsMatch(rule, request))) return null
    throwIamError('IAM_EVALUATE_RULE_PRIORITY_INVALID', { policyId: policy.id })
  }

  const indexed = indexedPolicy(policy)
  const idx = indexed.index

  // SECURITY: a policy with a throwable condition goes to the interpreter, since the early returns below can reach
  // a verdict before the throwing rule runs and the two modes must agree. `mayThrow` is cached with the index. So does
  // one whose patterns the interpreter refuses or charges to a check; see `chargePatternSteps`.
  if (idx.mayThrow || patternsNeedInterpreter(indexed.patternSteps)) {
    const decision = evaluatePolicy(policy, request, defaultEffect, caches, onRuleError)
    if (voteSource) voteSource.fromDefault = decision.applicable !== false && decision.rule === undefined
    return decision.applicable === false ? null : decision.allowed
  }

  const action = request.action
  const resType = request.resource.type

  // PERF: pre-computed answer for unconditional rules. A literal resource pattern matches the exact type only,
  // so parent prefixes must not be probed here.
  const actionMap = idx.precomputed.get(action)
  if (actionMap) {
    const precomputed = actionMap.get(resType)
    if (precomputed !== undefined) return precomputed
  }

  // Literal buckets match by exact key; a `:*` / `.*` rule is bucketed by its literal side and shape-checked below.
  const literalBuckets: Evaluate.IIndexedRule[][] = []
  const exactAR = idx.byActionResource.get(action)?.get(resType)
  if (exactAR) literalBuckets.push(exactAR)
  const algo = policy.algorithm

  // PERF: narrows the expansive scan to rules whose literal side already matches. Each still needs its other
  // side checked, and `wildcardBoth` needs both.
  const wildcardBuckets: Evaluate.IIndexedRule[][] = []
  const byAction = idx.byActionWildcardResource.get(action)
  if (byAction) wildcardBuckets.push(byAction)
  const byResource = idx.byResourceWildcardAction.get(resType)
  if (byResource) wildcardBuckets.push(byResource)
  if (idx.wildcardBoth.length > 0) wildcardBuckets.push(idx.wildcardBoth)

  // `hasCandidate` separates "no match" (null) from an answer; a literal bucket is an exact-key hit, so it counts.
  // SECURITY: the `effect` tests below are positive, so a row with an unrecognised effect would vote for neither
  // arm. `indexPolicy` sets `mayThrow` for one, which sends the policy to the interpreter to be refused instead.
  if (algo === 'deny-overrides') {
    let hasAllow = false
    let hasCandidate = literalBuckets.length > 0
    for (let bi = 0; bi < literalBuckets.length; bi++) {
      const bucket = literalBuckets[bi]!
      for (let i = 0; i < bucket.length; i++) {
        const entry = bucket[i]!
        if (entry.hasConditions && !evalConditionGroup(request, entry.rule.conditions, 0, caches)) continue
        if (entry.rule.effect === 'deny') return false
        if (entry.rule.effect === 'allow') hasAllow = true
      }
    }
    for (let bi = 0; bi < wildcardBuckets.length; bi++) {
      const bucket = wildcardBuckets[bi]!
      for (let i = 0; i < bucket.length; i++) {
        const entry = bucket[i]!
        if (!candidateShapeMatches(entry, action, resType)) continue
        hasCandidate = true
        if (entry.hasConditions && !evalConditionGroup(request, entry.rule.conditions, 0, caches)) continue
        if (entry.rule.effect === 'deny') return false
        if (entry.rule.effect === 'allow') hasAllow = true
      }
    }
    if (hasAllow) return true
    if (!hasCandidate) return null
    if (voteSource) voteSource.fromDefault = true
    return defaultEffect === 'allow'
  }

  // SECURITY: goes on after an allow. Reading a field can throw in any of the conditions left, which the index cannot
  // know, and the policy is then Indeterminate. An early deny is safe, as such a policy with a deny denies anyway.
  if (algo === 'allow-overrides') {
    let hasAllow = false
    let hasDeny = false
    let hasCandidate = literalBuckets.length > 0
    for (let bi = 0; bi < literalBuckets.length; bi++) {
      const bucket = literalBuckets[bi]!
      for (let i = 0; i < bucket.length; i++) {
        const entry = bucket[i]!
        if (entry.hasConditions && !evalConditionGroup(request, entry.rule.conditions, 0, caches)) continue
        if (entry.rule.effect === 'allow') hasAllow = true
        if (entry.rule.effect === 'deny') hasDeny = true
      }
    }
    for (let bi = 0; bi < wildcardBuckets.length; bi++) {
      const bucket = wildcardBuckets[bi]!
      for (let i = 0; i < bucket.length; i++) {
        const entry = bucket[i]!
        if (!candidateShapeMatches(entry, action, resType)) continue
        hasCandidate = true
        if (entry.hasConditions && !evalConditionGroup(request, entry.rule.conditions, 0, caches)) continue
        if (entry.rule.effect === 'allow') hasAllow = true
        if (entry.rule.effect === 'deny') hasDeny = true
      }
    }
    if (hasAllow) return true
    if (hasDeny) return false
    if (!hasCandidate) return null
    if (voteSource) voteSource.fromDefault = true
    return defaultEffect === 'allow'
  }

  // first-match (priority-aware) and highest-priority share this scan; both resolve equal priorities by source order.
  // NOTE: bucket order is not source order, so a tie compares the recorded `order` or the interpreter disagrees.
  let bestPriority = -Infinity
  let bestOrder = Infinity
  let bestEffect: AccessControl.Effect | null = null
  let hasCandidate = literalBuckets.length > 0
  for (let bi = 0; bi < literalBuckets.length; bi++) {
    const bucket = literalBuckets[bi]!
    for (let i = 0; i < bucket.length; i++) {
      const entry = bucket[i]!
      if (entry.hasConditions && !evalConditionGroup(request, entry.rule.conditions, 0, caches)) continue
      const p = rulePriority(entry.rule)
      if (p > bestPriority || (p === bestPriority && entry.order < bestOrder)) {
        bestPriority = p
        bestOrder = entry.order
        bestEffect = entry.rule.effect
      }
    }
  }
  for (let bi = 0; bi < wildcardBuckets.length; bi++) {
    const bucket = wildcardBuckets[bi]!
    for (let i = 0; i < bucket.length; i++) {
      const entry = bucket[i]!
      if (!candidateShapeMatches(entry, action, resType)) continue
      hasCandidate = true
      if (entry.hasConditions && !evalConditionGroup(request, entry.rule.conditions, 0, caches)) continue
      const p = rulePriority(entry.rule)
      if (p > bestPriority || (p === bestPriority && entry.order < bestOrder)) {
        bestPriority = p
        bestOrder = entry.order
        bestEffect = entry.rule.effect
      }
    }
  }
  if (bestEffect !== null) return bestEffect === 'allow'
  if (!hasCandidate) return null
  if (voteSource) voteSource.fromDefault = true
  return defaultEffect === 'allow'
}

/**
 * Out-parameter for {@link evaluate}: callers pass an empty object and read it after.
 * Carries the detail a verdict cannot, for metrics.
 */
export interface IEvalSignals {
  /**
   * `true` when an allow rests on the `defaultEffect` fallback: no policy applied, or one that applied had no
   * matching rule or could not be evaluated. Never set on a deny.
   */
  failOpen?: boolean
}
