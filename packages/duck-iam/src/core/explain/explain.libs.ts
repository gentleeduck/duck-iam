import { evalConditionGroup } from '../conditions/conditions'
import { evalCondition, isCondition, operandOf, refuseConditionItem } from '../conditions/conditions.libs'
import { toErrorMessage, toErrorText } from '../errors/normalize'
import {
  combiners,
  isAlgorithm,
  isRuleEffect,
  policyApplies,
  policyHasDenyRule,
  ranksByPriority,
  targetsProblem,
} from '../evaluate/evaluate.libs'
import { IAM_RBAC_POLICY_ID } from '../rbac/rbac'
import { matchesAction, matchesResource, resolve } from '../resolve'
import type { AccessControl, IamRequest } from '../types'
import type { Explain } from './explain.types'

/**
 * Trace a single leaf condition, capturing actual vs expected values and the result.
 * NOTE: `result` comes from `evalCondition`, the function the engine decides with, never the raw operator table,
 * which skips refusals. `actual` and `expected` are resolved again only because they are display values.
 */
function traceLeaf(req: IamRequest.IAccessRequest, cond: AccessControl.ICondition): Explain.ILeafTrace {
  const actual = resolve(req, cond.field)
  const expected = operandOf(req, cond)
  const result = evalCondition(req, cond)
  return { type: 'condition', field: cond.field, operator: cond.operator, expected, actual, result }
}

/**
 * A group's items, and the key the engine reads them under. `{}` is no conditions, the same as an empty `all`.
 * NOTE: called once `evalConditionGroup` has read the group, so it holds one of the keys, with a list, or none.
 */
function itemsOf(
  group: AccessControl.IConditionGroup,
): [Explain.IGroupTrace['logic'], ReadonlyArray<AccessControl.ICondition | AccessControl.IConditionGroup>] {
  if (group.all !== undefined) return ['all', group.all]
  if (group.any !== undefined) return ['any', group.any]
  if (group.none !== undefined) return ['none', group.none]
  return ['all', []]
}

/**
 * Recursively trace a condition group, producing child traces for each item.
 * SECURITY: `result` is what the engine answers, and what the engine refuses throws the same error here.
 * NOTE: items after the one that settled the group are traced too. The engine never asked those, so one it could not
 * have answered says nothing about the decision and is left out.
 */
function traceGroup(
  req: IamRequest.IAccessRequest,
  group: AccessControl.IConditionGroup,
  depth = 0,
): Explain.IGroupTrace {
  const result = evalConditionGroup(req, group, depth)
  const [logic, items] = itemsOf(group)
  const children: Explain.Trace[] = []
  // By index, as `evalConditionGroup` reads the list, so a hole is refused here as it is there.
  for (let i = 0; i < items.length; i++) {
    const item = items[i]
    try {
      // SECURITY: refused as `evalConditionGroup` refuses it; `isCondition` throws a bare `TypeError` on a non-object.
      if (item === null || typeof item !== 'object') refuseConditionItem(item)
      children.push(isCondition(item) ? traceLeaf(req, item) : traceGroup(req, item, depth + 1))
    } catch {
      // Left out: see the NOTE above.
    }
  }
  return { type: 'group', logic, result, children }
}

/** Trace a single rule evaluation: action match, resource match, and condition tree. */
function traceRule(rule: AccessControl.IRule, req: IamRequest.IAccessRequest): Explain.IRuleTrace {
  const actionMatch = rule.actions.some((a) => matchesAction(a, req.action))

  const resourceMatch = rule.resources.some((r) => matchesResource(r, req.resource.type))

  // `evalConditionGroup` throws on an unknown operator, a non-group `conditions` and an oversized regex input -
  // exactly the cases `explain()` exists for. Record the failure so `tracePolicy` can cast the Indeterminate vote.
  let conditions: Explain.IGroupTrace
  let conditionError: string | undefined
  try {
    conditions = traceGroup(req, rule.conditions)
  } catch (err) {
    conditionError = toErrorMessage(err)
    conditions = { type: 'group', logic: 'all', result: false, children: [] }
  }

  return {
    ruleId: rule.id,
    description: rule.description,
    effect: rule.effect,
    priority: rule.priority,
    actionMatch,
    resourceMatch,
    conditionsMet: conditions.result,
    conditions,
    matched: actionMatch && resourceMatch && conditions.result,
    ...(conditionError === undefined ? {} : { conditionError }),
  }
}

/**
 * The decision path's policy-level refusals, in the order `evaluate` applies them; `undefined` when it would answer.
 * SECURITY: without these the trace reports an allow for a policy the engine refuses, which is what `explain()` is
 * read to understand. Like both evaluators, only for a policy with a rule about this request.
 */
function policyRefusal(policy: AccessControl.IPolicy, matched: readonly AccessControl.IRule[]): string | undefined {
  const targets = targetsProblem(policy)
  if (targets !== undefined) return `targets cannot be read: ${targets}`
  if (!isAlgorithm(policy.algorithm)) {
    return `unknown combining algorithm "${toErrorText(policy.algorithm)}"`
  }
  if (ranksByPriority(policy.algorithm) && policy.rules.some((rule) => !Number.isFinite(rule.priority))) {
    return 'a rule priority is not a finite number'
  }
  const badEffect = matched.find((rule) => !isRuleEffect(rule.effect))
  return badEffect === undefined ? undefined : `unknown effect on rule "${badEffect.id}"`
}

/** The 3 fields every {@link Explain.IPolicyTrace} carries regardless of outcome. */
function policyTraceHeader(
  policy: AccessControl.IPolicy,
): Pick<Explain.IPolicyTrace, 'policyId' | 'policyName' | 'algorithm'> {
  return { policyId: policy.id, policyName: policy.name, algorithm: policy.algorithm }
}

/**
 * Trace a full policy evaluation: target matching, rule traces, and the combining algorithm's result.
 *
 * @param defaultEffect - Effect to record when no rule fires.
 * @returns An {@link Explain.IPolicyTrace} describing the policy's outcome.
 */
export function tracePolicy(
  policy: AccessControl.IPolicy,
  req: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect,
): Explain.IPolicyTrace {
  const targetMatch = policyApplies(policy, req)

  if (!targetMatch) {
    return {
      ...policyTraceHeader(policy),
      targetMatch: false,
      rules: [],
      result: defaultEffect,
      reason: `Policy "${policy.id}" targets do not match. Defaulted to ${defaultEffect}`,
    }
  }

  const ruleTraces = policy.rules.map((rule) => traceRule(rule, req))
  // No rule is about this request, so the policy has no say in it, and nothing else about it is looked at.
  if (!ruleTraces.some((r) => r.actionMatch && r.resourceMatch)) {
    return {
      ...policyTraceHeader(policy),
      targetMatch: true,
      rules: ruleTraces,
      result: defaultEffect,
      reason: `No matching rules. Defaulted to ${defaultEffect}`,
    }
  }
  const matched = policy.rules.filter((_, i) => ruleTraces[i]?.matched)

  // SECURITY: a rule that threw, or a policy the decision path refuses, is Indeterminate rather than "did not
  // match"; combining the survivors would report an allow the decision path never gives. Uses `evaluate`'s own
  // `policyHasDenyRule` so the two cannot drift.
  // Only a rule whose targets match: `ruleApplies` never evaluates the conditions of one that does not, so an
  // unrelated rule's throwing condition must not poison the policy here either. The allow-only RBAC union lets a
  // throwing rule abstain, as `evaluatePolicy` does, since skipping one there can only lose access.
  const abstainOnThrow = policy.id === IAM_RBAC_POLICY_ID && !policyHasDenyRule(policy)
  const threw =
    !abstainOnThrow && ruleTraces.some((r) => r.conditionError !== undefined && r.actionMatch && r.resourceMatch)
  const cause = threw ? undefined : policyRefusal(policy, matched)
  if (threw || cause !== undefined) {
    const hasDeny = policyHasDenyRule(policy)
    const detail = cause === undefined ? '' : `: ${cause}`
    return {
      ...policyTraceHeader(policy),
      targetMatch: true,
      rules: ruleTraces,
      result: hasDeny ? 'deny' : defaultEffect,
      reason: hasDeny
        ? `Policy evaluation error${detail} - denied (indeterminate)`
        : `Policy evaluation error${detail} - defaulted to ${defaultEffect} (indeterminate)`,
    }
  }

  // SECURITY: `evaluate`'s own combiner, so the trace cannot name another rule than the one that decided.
  const { effect, reason, rule } = combiners[policy.algorithm](
    matched.map((rule) => ({ rule, effect: rule.effect })),
    defaultEffect,
  )

  return {
    ...policyTraceHeader(policy),
    targetMatch: true,
    rules: ruleTraces,
    result: effect,
    reason,
    decidingRuleId: rule?.id,
    decidingRule: rule,
  }
}
