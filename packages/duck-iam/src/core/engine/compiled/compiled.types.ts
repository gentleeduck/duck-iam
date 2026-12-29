import type { IHeldGrantSteps } from '../../evaluate/evaluate.libs'
import type { IGrantOrigin } from '../../rbac/rbac.libs'
import type { AccessControl } from '../../types'
import type { PatternMap } from './compiled.patterns'

/**
 * The most cells the compiled table holds: one for each pair of an action and a resource that a role or a policy names,
 * about 21 bytes each, in every process that checks. A cell that a policy's conditional or contested rule covers holds
 * a group of that policy's rules besides, about 110 to 180 bytes for each such policy, which this limit does not count:
 * one policy whose rules are conditional over a million cells takes about 170 MB. A table that would hold more cells is
 * not built, and every check is denied; `admin.savePolicy`, `admin.saveRole` and `admin.import` refuse the write that would get there. The index of
 * the policies the table leaves out counts toward it as well; see {@link IAM_INDEX_ENTRY_COST}.
 * SECURITY: the pairs grow with the square of the names. A 130 KB policy that named 5,000 actions and 5,000 resources
 * asked every process for half a gigabyte, and one of 671 KB within every limit of `validatePolicy` for about twenty
 * gigabytes.
 */
export const IAM_MAX_TABLE_PAIRS = 1_000_000

/**
 * What one entry in the index of a policy the table leaves out counts against {@link IAM_MAX_TABLE_PAIRS}. A policy with
 * a wildcard in a rule or in `targets` is read through an index of its rules instead, which files an entry for each
 * rule, and for a rule that names its actions and resources, for each action and each pair of them. An entry takes up
 * to about 265 bytes where a cell takes 22, and 90 to 130 in the usual shapes.
 */
export const IAM_INDEX_ENTRY_COST = 12

/**
 * How the flat policies answer one (action, resource) cell: none has a rule there, so they do not vote (`NONE`), it is
 * settled at compile time (`CONST_*`), or the cell's groups are evaluated per request (`DYNAMIC`: conditions, role
 * targets, or an allow and a deny).
 */
export enum CellKind {
  NONE = 0,
  CONST_DENY = 1,
  CONST_ALLOW = 2,
  DYNAMIC = 3,
}

/** A role permission that takes more than a bit test, listed under the id of every role that holds it. */
export interface RbacGrant {
  /** The role whose permission it is, and that permission, named in what a throw of its conditions reports. */
  readonly origin: IGrantOrigin
  /** The scope it needs, if any. See `effectiveScopeOf`. */
  readonly scope?: string
  /** The conditions it needs, if any. See `conditionsOf`. */
  readonly conditions?: AccessControl.IConditionGroup
  /** The last pass over held grants that tried it. A subject meets it once per held role that has or inherits it. */
  triedBy: number
  /**
   * Its share of the pattern budget of a check, when its conditions hold a literal `matches` pattern: one for each
   * permission's conditions, as the roles' policy keeps one, so a grant held through many roles counts once. See
   * `heldGrantsRefusal`.
   */
  readonly steps?: IHeldGrantSteps
}

/** Grants by the id of the role holding them, so a check reads only those of the roles its subject holds. */
export type RbacGrantsByRole = ReadonlyMap<string, readonly RbacGrant[]>

/** One policy's pre-filtered candidate rules for a single (action, resource) cell. */
export interface DynamicPolicyGroup {
  readonly rules: readonly AccessControl.IRule[]
  /** The policy itself, for its algorithm and so a rotten rule can be reported via `onPolicyError`. */
  readonly policy: AccessControl.IPolicy
  /** Subject must hold one of these roles for this group to vote. `undefined` = applies to everyone. */
  readonly targetRoles?: readonly string[]
}

/**
 * The model baked into flat arrays indexed by `actionId * nResources + resourceId`, so most checks are a bit test.
 * NOTE: never mutated, {@link RbacGrant.triedBy} aside; replaced wholesale on invalidation so a request already
 * reading it sees one consistent model.
 */
export interface CompiledTable {
  readonly nResources: number
  readonly actionId: ReadonlyMap<string, number>
  readonly resourceId: ReadonlyMap<string, number>
  readonly roleId: ReadonlyMap<string, number>
  readonly policyCombine: AccessControl.PolicyCombine
  /**
   * `IConfig.scopeMode`, baked in because {@link RbacGrant} scopes are matched at lookup;
   * `'hierarchical'` also matches descendant scopes.
   */
  readonly scopeMode: 'flat' | 'hierarchical'
  /** idx = actionId(a) * nResources + resourceId(r) indexes every array below. */
  readonly kind: Uint8Array
  /** The cell's row of `allow`, or `-1` when no role grants the cell outright. Filled regardless of `kind`. */
  readonly allowRow: Int32Array
  /**
   * RBAC grant masks, `words` numbers per row and one bit per role: role r (see `roleId`) is bit `r & 31` of word
   * `r >> 5`. Read only by `rbacVote()`.
   */
  readonly allow: Uint32Array
  readonly words: number
  /** Valid when kind === DYNAMIC. */
  readonly dynamic: (readonly DynamicPolicyGroup[] | undefined)[]
  /** Role permissions with a literal action and resource and a scope and/or conditions, per cell. */
  readonly rbacDynamic: (RbacGrantsByRole | undefined)[]
  /**
   * Role permissions with a wildcarded action or resource, by action pattern and then resource pattern.
   * WARN: `allow`, `rbacDynamic` and this are OR'd into ONE RBAC vote; as three voters an 'and' table would veto.
   */
  readonly rbacWildcard: PatternMap<ReadonlyMap<string, RbacGrantsByRole>>
  /** Every resource pattern in `rbacWildcard`, to find the ones that match a request. */
  readonly rbacWildcardResources: PatternMap<string>
  /**
   * Policies outside the flat model, run per request via `evaluatePolicyFast`; see `isResidualPolicy` for what keeps
   * one out. Excludes RBAC; see `rbacWildcard`.
   */
  readonly residualPolicies: readonly AccessControl.IPolicy[]
  /** Whether a role permission's conditions hold a literal `matches` pattern, so a check counts the ones it holds. */
  readonly rbacPatterns: boolean
}
