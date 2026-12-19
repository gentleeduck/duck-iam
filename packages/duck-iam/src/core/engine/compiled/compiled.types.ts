import type { AccessControl } from '../../types'

/**
 * How the flat policies answer one (action, resource) cell: `CONST_*` is settled at compile time, `DYNAMIC`
 * (conditions, role targets, or an allow and a deny) evaluates the cell's groups per request.
 */
export enum CellKind {
  CONST_DENY = 0,
  CONST_ALLOW = 1,
  DYNAMIC = 2,
}

/**
 * A literal-action/resource role permission with a scope and/or conditions, listed under every role that holds it.
 * WARN: folded into the single RBAC vote by `rbacVote()`, never a separate voter; see `CompiledTable.rbacResidual`.
 */
export interface RbacGrant {
  /** The scope it needs, if any. See `effectiveScopeOf`. */
  readonly scope?: string
  /** The conditions it needs, if any. See `conditionsOf`. */
  readonly conditions?: AccessControl.IConditionGroup
  /** The last vote that tried this grant, which a subject meets once per held role that has or inherits it. */
  triedBy: number
}

/** One policy's pre-filtered candidate rules for a single (action, resource) cell. */
export interface DynamicPolicyGroup {
  readonly policyId: string
  readonly algorithm: AccessControl.CombiningAlgorithm
  readonly rules: readonly AccessControl.IRule[]
  /** The policy itself, so a rotten rule can be reported via `onPolicyError`. */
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
  /** 0 means no flat policy has a rule at this cell, so that layer does not vote. */
  readonly touched: Uint8Array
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
  /**
   * Scoped and/or conditioned literal role permissions per cell, by the id of the role holding them. `rbacVote()`
   * checks them after the mask misses and before `rbacResidual`, as part of the one RBAC vote.
   */
  readonly rbacDynamic: (ReadonlyMap<string, readonly RbacGrant[]> | undefined)[]
  /** True when any flat-eligible ABAC policy exists (RBAC is tracked separately - see `hasRbacSource`). */
  readonly hasFlatSource: boolean
  /** True when any role grants a permission; only then does RBAC vote in `lookup()`. */
  readonly hasRbacSource: boolean
  /**
   * The `__rbac__`-style policy for wildcarded action/resource role permissions, or `null` if there are none.
   * WARN: `allow`, `rbacDynamic` and this are OR'd into ONE RBAC vote; as three voters an 'and' table would veto.
   */
  readonly rbacResidual: AccessControl.IPolicy | null
  /**
   * Policies outside the flat model, run per request via `evaluatePolicyFast`; see `isResidualPolicy` for what keeps
   * one out. Excludes RBAC; see `rbacResidual`.
   */
  readonly residualPolicies: readonly AccessControl.IPolicy[]
}
