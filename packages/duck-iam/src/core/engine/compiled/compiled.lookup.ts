/** biome-ignore-all lint/style/noNonNullAssertion: hot-path index iteration is guarded by `i < arr.length`. */
import { evalConditionGroup } from '../../conditions/conditions'
import { withIamErrorMeta } from '../../errors/errors'
import { evaluatePolicyFast, type IVoteSource } from '../../evaluate/evaluate'
import {
  closePatternBudget,
  combiners,
  heldGrantsBudgetError,
  heldGrantsStepsRefusal,
  nextHeldGrantCount,
  openPatternBudget,
  policyHasDenyRule,
  safeErrorReport,
  sharedConditionsHold,
} from '../../evaluate/evaluate.libs'
import { IAM_RBAC_CONDITION_DEPTH, rolesToPolicy } from '../../rbac/rbac'
import type { AccessControl, IamRequest } from '../../types'
import { scopeCovers } from '../engine.libs'
import { CellKind, type CompiledTable, type RbacGrant, type RbacGrantsByRole } from './compiled.types'

type Caches = { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> }

// Each policy votes once and the roles vote once. Only which votes were cast matters, not how many or in what order,
// so a check keeps them as bits of one number. `0` is no vote at all.
const ALLOW = 1
const DENY = 2
/** It applies, but no rule or grant decided, so it votes `defaultEffect`. */
const UNDECIDED = 4

/**
 * Reports what a policy threw and gives the vote it casts then.
 * SECURITY: Indeterminate, as in the interpreter, never an abstain. Dropping the vote would let production over-allow.
 */
function voteOfThrown(
  err: unknown,
  policy: AccessControl.IPolicy,
  onPolicyError?: AccessControl.PolicyErrorHandler,
): number {
  safeErrorReport(onPolicyError, err, policy)
  return policyHasDenyRule(policy) ? DENY : UNDECIDED
}

/** The votes of the flat policies with a rule at this cell. */
function flatVotes(
  table: CompiledTable,
  idx: number,
  req: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect,
  caches?: Caches,
  onPolicyError?: AccessControl.PolicyErrorHandler,
): number {
  const kind = table.kind[idx]
  if (kind === CellKind.NONE) return 0
  if (kind === CellKind.CONST_ALLOW) return ALLOW
  if (kind === CellKind.CONST_DENY) return DENY

  let votes = 0
  for (const { policy, rules, targetRoles } of table.dynamic[idx]!) {
    // A subject without a targeted role gets no vote from the policy, as in policyApplies().
    if (targetRoles && !targetRoles.some((role) => req.subject.roles.includes(role))) continue
    try {
      const matched = rules
        .filter((rule) => evalConditionGroup(req, rule.conditions, 0, caches))
        .map((rule) => ({ rule, effect: rule.effect }))
      // NOTE: `isResidualPolicy` keeps an unknown or inherited algorithm out of the table, so this index is
      // always an own property; `evaluatePolicyFast` is what refuses one.
      const decision = combiners[policy.algorithm](matched, defaultEffect)
      votes |= decision.rule === undefined ? UNDECIDED : decision.effect === 'allow' ? ALLOW : DENY
    } catch (err) {
      // WARN: ask the whole policy, as the interpreter does, not `rules`, which holds only this cell's rules.
      votes |= voteOfThrown(err, policy, onPolicyError)
    }
  }
  return votes
}

/** The policy a bad role permission is reported under, as the interpreter does. Never evaluated. */
const RBAC_POLICY: AccessControl.IPolicy = Object.freeze(rolesToPolicy([]))

/** Numbers the passes over held grants, for {@link RbacGrant.triedBy}. */
let passes = 0

/**
 * Whether a grant in `byRole` that the subject holds applies to the request. Each is caught on its own, so a bad
 * permission skips only itself (as `rulesAbstainOnThrow`).
 * NOTE: abstaining per grant loses no deny, because role permissions are allow-only.
 * PERF: conditions are the slow part, so they are asked only when no held grant applies without any.
 */
function heldGrantApplies(
  byRole: RbacGrantsByRole,
  req: IamRequest.IAccessRequest,
  scopeMode: 'flat' | 'hierarchical',
  overBudget: boolean,
  count: number,
  caches?: Caches,
  onPolicyError?: AccessControl.PolicyErrorHandler,
): boolean {
  const pass = ++passes
  const { roles } = req.subject
  let conditional: RbacGrant[] | undefined
  for (let i = 0; i < roles.length; i++) {
    const grants = byRole.get(roles[i]!)
    if (!grants) continue
    for (let k = 0; k < grants.length; k++) {
      const grant = grants[k]!
      if (grant.triedBy === pass) continue
      grant.triedBy = pass
      // Past the pattern budget a grant with a pattern abstains; see `heldPatternSteps`.
      if (overBudget && grant.steps !== undefined) continue
      if (grant.scope !== undefined && !scopeCovers(grant.scope, req.scope, scopeMode)) continue
      if (grant.conditions === undefined) return true
      conditional ??= []
      conditional.push(grant)
    }
  }
  if (!conditional) return false
  for (let i = 0; i < conditional.length; i++) {
    const grant = conditional[i]!
    try {
      // NOTE: not depth `0`: `rolesToPolicy` nests `perm.conditions` one level down, and the limits must match.
      // Conditions with a pattern run once a check, however many grants share them; see `sharedConditionsHold`.
      const share = grant.steps
      if (
        share === undefined
          ? evalConditionGroup(req, grant.conditions!, IAM_RBAC_CONDITION_DEPTH, caches)
          : sharedConditionsHold(share, count, req, grant.conditions!, IAM_RBAC_CONDITION_DEPTH, caches)
      ) {
        return true
      }
    } catch (err) {
      // The role is named, as the interpreter names it, so the permission to fix can be found among many roles.
      safeErrorReport(onPolicyError, withIamErrorMeta(err, grant.origin), RBAC_POLICY)
    }
  }
  return false
}

/**
 * The roles' single vote, OR'd over `allow`, `rbacDynamic` and `rbacWildcard`. A miss is undecided when any role
 * grants this pair, even one this subject lacks; otherwise the roles do not vote. See `CompiledTable.rbacWildcard`
 * for why it is ONE vote.
 * PERF: only the roles the subject holds are looked at, so the cost does not grow with the catalog.
 */
function rbacVote(
  table: CompiledTable,
  idx: number,
  action: string,
  resource: string,
  req: IamRequest.IAccessRequest,
  caches?: Caches,
  onPolicyError?: AccessControl.PolicyErrorHandler,
): number {
  // SECURITY: charged before any grant is tried, and before the policies, as the interpreter reads the roles first.
  let overBudget = false
  // One count for the check, by which each share is charged once and runs once.
  const count = table.rbacPatterns ? nextHeldGrantCount() : 0
  if (count !== 0) {
    const refused = heldGrantsStepsRefusal(heldPatternSteps(table, idx, action, resource, req, count))
    if (refused !== undefined) {
      overBudget = true
      safeErrorReport(onPolicyError, heldGrantsBudgetError(refused), RBAC_POLICY)
    }
  }
  const { roles } = req.subject
  // Whether any role at all grants this pair, this subject's or not.
  let granted = false

  // NOTE: the cells are shared with ABAC, so finding one does not mean some role grants it.
  if (idx !== -1) {
    const row = table.allowRow[idx]!
    if (row !== -1) {
      granted = true
      const { allow, roleId } = table
      const base = row * table.words
      for (let i = 0; i < roles.length; i++) {
        const role = roleId.get(roles[i]!)
        if (role !== undefined && (allow[base + (role >> 5)]! & (1 << (role & 31))) !== 0) return ALLOW
      }
    }

    const byRole = table.rbacDynamic[idx]
    if (byRole) {
      granted = true
      if (heldGrantApplies(byRole, req, table.scopeMode, overBudget, count, caches, onPolicyError)) return ALLOW
    }
  }

  const { rbacWildcard, rbacWildcardResources } = table
  for (let i = 0; i < rbacWildcard.places; i++) {
    const byResource = rbacWildcard.at(i, action)
    if (byResource === undefined) continue
    for (let j = 0; j < rbacWildcardResources.places; j++) {
      const pattern = rbacWildcardResources.at(j, resource)
      const byRole = pattern === undefined ? undefined : byResource.get(pattern)
      if (byRole === undefined) continue
      granted = true
      if (heldGrantApplies(byRole, req, table.scopeMode, overBudget, count, caches, onPolicyError)) return ALLOW
    }
  }
  return granted ? UNDECIDED : 0
}

/**
 * The steps the patterns of the role permissions the request holds take together: those for its action and resource,
 * of a role the subject holds, at a scope where they hold, each counted once however many roles held pass it on, as
 * `heldGrantsRefusal` counts them in the interpreter.
 * SECURITY: each role is held to the limit when it is saved, but a check ran the patterns of every grant it holds, so
 * two roles each just under it cost twice what one check may spend.
 * PERF: run only when a role permission holds a pattern.
 */
function heldPatternSteps(
  table: CompiledTable,
  idx: number,
  action: string,
  resource: string,
  req: IamRequest.IAccessRequest,
  count: number,
): number {
  let steps = idx === -1 ? 0 : stepsIn(table.rbacDynamic[idx], req, table.scopeMode, count)
  const { rbacWildcard, rbacWildcardResources } = table
  for (let i = 0; i < rbacWildcard.places; i++) {
    const byResource = rbacWildcard.at(i, action)
    if (byResource === undefined) continue
    for (let j = 0; j < rbacWildcardResources.places; j++) {
      const pattern = rbacWildcardResources.at(j, resource)
      if (pattern !== undefined) steps += stepsIn(byResource.get(pattern), req, table.scopeMode, count)
    }
  }
  return steps
}

/** {@link heldPatternSteps} of the grants in `byRole`, those of `count` already counted left out. */
function stepsIn(
  byRole: RbacGrantsByRole | undefined,
  req: IamRequest.IAccessRequest,
  scopeMode: 'flat' | 'hierarchical',
  count: number,
): number {
  if (byRole === undefined) return 0
  const { roles } = req.subject
  let steps = 0
  for (let i = 0; i < roles.length; i++) {
    const grants = byRole.get(roles[i]!)
    if (!grants) continue
    for (let k = 0; k < grants.length; k++) {
      const share = grants[k]!.steps
      if (share === undefined || share.countedBy === count) continue
      const scope = grants[k]!.scope
      if (scope !== undefined && !scopeCovers(scope, req.scope, scopeMode)) continue
      share.countedBy = count
      steps += share.steps
    }
  }
  return steps
}

/** The votes of the policies that fit no cell, each run against the request. */
function residualVotes(
  policies: readonly AccessControl.IPolicy[],
  req: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect,
  caches?: Caches,
  onPolicyError?: AccessControl.PolicyErrorHandler,
): number {
  const source: IVoteSource = { fromDefault: false }
  let votes = 0
  for (const policy of policies) {
    try {
      const allowed = evaluatePolicyFast(policy, req, defaultEffect, caches, source, onPolicyError)
      if (allowed !== null) votes |= source.fromDefault ? UNDECIDED : allowed ? ALLOW : DENY
    } catch (err) {
      votes |= voteOfThrown(err, policy, onPolicyError)
    }
  }
  return votes
}

/**
 * Answers every request, with no fallthrough: combines the votes of the flat policies, the roles and the residual
 * policies. Must reach the interpreter's verdict. Raises `failOpen` when an allow rests on `defaultEffect`.
 */
export function lookup(
  table: CompiledTable,
  action: string,
  resource: string,
  req: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect = 'deny',
  onPolicyError?: AccessControl.PolicyErrorHandler,
  signals?: { failOpen?: boolean },
  caches?: Caches,
): boolean {
  const a = table.actionId.get(action)
  const r = table.resourceId.get(resource)
  const idx = a === undefined || r === undefined ? -1 : a * table.nResources + r

  let votes = idx === -1 ? 0 : flatVotes(table, idx, req, defaultEffect, caches, onPolicyError)
  // SECURITY: the patterns of the policies one check reads share one budget, as in `evaluate`, with those of the role
  // permissions it holds, which the interpreter reads first. Every policy that holds one is residual, and is charged
  // here in the order the interpreter charges it.
  const outer = openPatternBudget()
  try {
    votes |= rbacVote(table, idx, action, resource, req, caches, onPolicyError)
    votes |= residualVotes(table.residualPolicies, req, defaultEffect, caches, onPolicyError)
  } finally {
    closePatternBudget(outer)
  }

  const onDefault = votes === 0 || (votes & UNDECIDED) !== 0
  // Under allow-overrides an allow by a rule decides whatever the fallback says, so the verdict does not rest on it.
  const ruleOverrides = table.policyCombine === 'allow-overrides' && (votes & ALLOW) !== 0
  if (onDefault) votes |= defaultEffect === 'allow' ? ALLOW : DENY
  // NOTE: 'first-applicable' would fold as 'and' (stricter); `IamEngine._getCompiledTable` keeps it off this path.
  const allowed = table.policyCombine === 'allow-overrides' ? (votes & ALLOW) !== 0 : (votes & DENY) === 0
  if (signals && allowed && onDefault && !ruleOverrides && defaultEffect === 'allow') signals.failOpen = true
  return allowed
}
