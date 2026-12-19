/**
 * Compiled table vs interpreter over seeded catalogs; replay or widen with `DUCKIAM_VERDICT_SEED` / `_CONFIGS`.
 * NOTE: not `*.e2e.test.ts` on purpose - `bun run test` excludes that suffix, and this needs no infrastructure.
 */
import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { iamBuildPermissionKey } from '../../../shared/keys'
import { mulberry32 } from '../../../test/mulberry32'
import { hasIamErrorCode } from '../../errors'
import type { AccessControl, IamPrimitives } from '../../types'
import { CellKind, compileTable } from '../compiled/compiled.compile'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

/** Independent, deterministic per-iteration seed derived from the master seed. */
function seedFor(base: number, i: number): number {
  let h = (base ^ Math.imul(i + 1, 0x9e3779b9)) >>> 0
  h = Math.imul(h ^ (h >>> 16), 0x45d9f3b)
  h = Math.imul(h ^ (h >>> 16), 0x45d9f3b)
  h = (h ^ (h >>> 16)) >>> 0
  return h
}

function hex(n: number): string {
  return `0x${(n >>> 0).toString(16)}`
}

const SEED = Number(process.env.DUCKIAM_VERDICT_SEED ?? 0x51ded00d) >>> 0
// 6000 catalogs x 16 comparisons ~= 96k verdict pairs. WARN: keep it past iterations 1369 and 4710, which
// reproduced divergences under the default seed, or the sweep goes green without reaching them. For the same reason,
// the generator may only make a new random draw behind `ISweep.manyRoles`: one extra draw reshuffles every later one.
const CONFIG_COUNT = Number(process.env.DUCKIAM_VERDICT_CONFIGS ?? 6000)
const REQUESTS_PER_CONFIG = 12
/** `explain()` traces every policy without short-circuiting, so a subset of each catalog's requests is compared. */
const EXPLAINED_PER_CONFIG = 3

function randInt(rng: () => number, min: number, max: number): number {
  return min + Math.floor(rng() * (max - min + 1))
}
function randBool(rng: () => number, pTrue = 0.5): boolean {
  return rng() < pTrue
}
function pick<T>(rng: () => number, arr: readonly T[]): T {
  return arr[Math.floor(rng() * arr.length)]!
}
function pickN<T>(rng: () => number, arr: readonly T[], n: number): T[] {
  const pool = [...arr]
  const count = Math.min(n, pool.length)
  const out: T[] = []
  for (let k = 0; k < count; k++) {
    const idx = Math.floor(rng() * pool.length)
    out.push(pool[idx]!)
    pool.splice(idx, 1)
  }
  return out
}

const ACTIONS = ['read', 'update', 'delete', 'post:create', 'post:edit', 'view:summary', 'admin.reset'] as const
const RESOURCES = ['post', 'comment', 'doc', 'secret', 'org.team', 'org.team.a', 'billing'] as const
const WILDCARD_ACTIONS = ['*', 'post:*', 'view:*', 'admin.*'] as const
const WILDCARD_RESOURCES = ['*', 'org.*', 'org:*'] as const
/** For the many-role sweep alone: one pattern inside another. */
const NESTED_WILDCARD_RESOURCES = [...WILDCARD_RESOURCES, 'org.team.*'] as const
const SCOPES = ['org-1', 'org-2', 'org-1.team-a', 'org-1.team-a.sub', ''] as const
const DEPTS = ['eng', 'sales', 'ops'] as const
/**
 * For the many-role sweep alone: texts that a condition would look up in the request, and the `null` of a nullable
 * column, which the types do not allow. A role's scope is only ever compared.
 */
const ODD_SCOPES = [...SCOPES, '$scope', '$subject.attributes.dept', null] as readonly string[]
/** What those match as they are written, and what they would match if they were looked up. */
const ODD_REQUEST_SCOPES = [...ODD_SCOPES, '$subject.attributes.dept.sub', ...DEPTS] as readonly string[]
const TAGS = ['vip', 'trial', 'internal'] as const
const SUBJECT_IDS = ['u0', 'u1', 'u2', 'u3', 'u4', 'u5'] as const
const ALGORITHMS = ['deny-overrides', 'allow-overrides', 'first-match', 'highest-priority'] as const

/** One run over generated catalogs. */
interface ISweep {
  readonly name: string
  readonly configs: number
  /** Role counts, cycled. */
  readonly roleCounts: readonly number[]
  /**
   * A third of the people hold anything up to the whole catalog. Wildcard grants get scopes, conditions, patterns
   * inside one another and a wildcard on both sides. Some ids and scopes start with `$`, and some scopes are `null`.
   * Some conditions are groups of groups, with one that throws before or after the one that settles them.
   */
  readonly manyRoles: boolean
  /** Whether {@link crowd} then puts most grants and requests on one action and resource. */
  readonly crowded: boolean
}

/** A grant mask has one 32-bit word per 32 roles, so the sweeps sit on either side of a full word. */
const SWEEPS: readonly ISweep[] = [
  {
    configs: CONFIG_COUNT,
    crowded: false,
    manyRoles: false,
    name: 'small catalogs',
    roleCounts: [0, 1, 2, 3, 5, 8, 31, 32, 33, 64, 65],
  },
  {
    configs: Math.ceil(CONFIG_COUNT / 8),
    crowded: false,
    manyRoles: true,
    name: 'up to 1,000 roles',
    roleCounts: [1, 31, 32, 33, 63, 64, 65, 100, 1000],
  },
  {
    configs: Math.ceil(CONFIG_COUNT / 4),
    crowded: true,
    manyRoles: true,
    name: 'many grants on one resource',
    roleCounts: [2, 3, 4, 5, 8, 33, 40],
  },
]

/** Counters for the distribution assertions, which fail a generator that keeps emitting one trivial catalog. */
interface IStats {
  comparisons: number
  allow: number
  deny: number
  roleCounts: Map<number, number>
  heldOver32: number
  oddRoleId: number
  oddScope: number
  wildcardPerm: number
  conditionedWildcardPerm: number
  doubleWildcardPerm: number
  scopedPerm: number
  roleLevelScope: number
  conditionedPerm: number
  cyclicInherits: number
  diamondInherits: number
  emptyAnyCondition: number
  failOpenAllow: number
  deepCondition: number
  unknownGroupKey: number
  throwingOperator: number
  unknownOperator: number
  unknownAlgorithm: number
  roleTargetedPolicy: number
  literalTargetedPolicy: number
  wildcardTargetedPolicy: number
  wildcardRulePattern: number
  groupedCondition: number
  scopedAssignment: number
  hierarchicalMode: number
  defaultAllow: number
  combineAllowOverrides: number
  constAllowCells: number
  constDenyCells: number
  dynamicCells: number
  rbacDynamicCells: number
  residualPolicies: number
  nonFinitePriority: number
}

function newStats(): IStats {
  return {
    allow: 0,
    combineAllowOverrides: 0,
    comparisons: 0,
    conditionedPerm: 0,
    conditionedWildcardPerm: 0,
    constAllowCells: 0,
    constDenyCells: 0,
    cyclicInherits: 0,
    deepCondition: 0,
    defaultAllow: 0,
    deny: 0,
    diamondInherits: 0,
    doubleWildcardPerm: 0,
    dynamicCells: 0,
    emptyAnyCondition: 0,
    failOpenAllow: 0,
    groupedCondition: 0,
    heldOver32: 0,
    hierarchicalMode: 0,
    literalTargetedPolicy: 0,
    nonFinitePriority: 0,
    oddRoleId: 0,
    oddScope: 0,
    rbacDynamicCells: 0,
    residualPolicies: 0,
    roleCounts: new Map<number, number>(),
    roleLevelScope: 0,
    roleTargetedPolicy: 0,
    scopedAssignment: 0,
    scopedPerm: 0,
    throwingOperator: 0,
    unknownAlgorithm: 0,
    unknownGroupKey: 0,
    unknownOperator: 0,
    wildcardPerm: 0,
    wildcardRulePattern: 0,
    wildcardTargetedPolicy: 0,
  }
}

/** Nests `{all:[...]}` `depth` levels around a leaf; 8..12 straddles the fail-closed `MAX_CONDITION_DEPTH` (10). */
function nestedCondition(depth: number, leaf: AccessControl.ICondition): AccessControl.IConditionGroup {
  let group: AccessControl.IConditionGroup = { all: [leaf] }
  for (let i = 1; i < depth; i++) group = { all: [group] }
  return group
}

function randomCondition(rng: () => number, stats: IStats): AccessControl.IConditionGroup {
  // Weighted toward unconditional rules, the only thing that lowers a cell to CONST_ALLOW / CONST_DENY;
  // a uniform draw exercised only DYNAMIC cells.
  if (randBool(rng, 0.3)) return { all: [] }
  switch (randInt(rng, 0, 11)) {
    case 0:
      return { all: [] } // unconditionally true - lowers into a CONST cell
    case 1:
      stats.emptyAnyCondition++
      // Always false; `matchesUnconditionally` refuses to lower it, so it lands in a DYNAMIC cell.
      return { any: [] }
    case 2:
      return { all: [{ field: 'subject.id', operator: 'eq', value: '$resource.attributes.ownerId' }] }
    case 3:
      return {
        all: [
          {
            field: 'subject.attributes.level',
            operator: pick(rng, ['gte', 'lt', 'eq'] as const),
            value: randInt(rng, 0, 5),
          },
        ],
      }
    case 4:
      return {
        any: [
          { field: 'subject.attributes.dept', operator: 'eq', value: pick(rng, DEPTS) },
          { field: 'subject.attributes.active', operator: 'eq', value: true },
        ],
      }
    case 5:
      return { none: [{ field: 'subject.attributes.tags', operator: 'contains', value: pick(rng, TAGS) }] }
    case 6:
      return { all: [{ field: 'scope', operator: 'starts_with', value: pick(rng, ['org-1', 'org-2']) }] }
    case 7: {
      stats.deepCondition++
      return nestedCondition(randInt(rng, 8, 12), {
        field: 'subject.attributes.level',
        operator: 'gte',
        value: randInt(rng, 0, 5),
      })
    }
    case 8: {
      stats.throwingOperator++
      // `blob` is 3000 units, over MAX_REGEX_INPUT_LENGTH (2048), so `matches` throws; both evaluators must
      // resolve that to Indeterminate identically.
      return { all: [{ field: 'subject.attributes.blob', operator: 'matches', value: '^a+b' }] }
    }
    case 9: {
      stats.unknownOperator++
      // An unknown operator, as a store row can carry; reaches `evalCondition`'s unknown-operator throw.
      const op = 'no-such-operator' as AccessControl.Operator
      return { all: [{ field: 'subject.attributes.level', operator: op, value: 1 }] }
    }
    case 10: {
      stats.unknownGroupKey++
      // A typo'd group key: `evalConditionGroup` reads it as false and `matchesUnconditionally` will not lower it.
      const bad = { alll: [{ field: 'subject.id', operator: 'exists' }] } as unknown as AccessControl.IConditionGroup
      return bad
    }
    default:
      return { all: [{ field: 'resource.attributes.ownerId', operator: 'exists' }] }
  }
}

/** A rule's or a permission's conditions. */
function genConditions(rng: () => number, manyRoles: boolean, stats: IStats): AccessControl.IConditionGroup {
  if (!manyRoles || randBool(rng, 0.7)) return randomCondition(rng, stats)
  stats.groupedCondition++
  const items = Array.from({ length: randInt(rng, 2, 3) }, () => randomCondition(rng, stats))
  return pick(rng, [{ all: items }, { any: items }, { none: items }])
}

/** A role's or a permission's scope. One draw in both sweeps, so the small catalogs stay what they were. */
function genScope(rng: () => number, manyRoles: boolean, stats: IStats): string {
  const scope = pick(rng, manyRoles ? ODD_SCOPES : SCOPES)
  if (scope === null || scope.startsWith('$')) stats.oddScope++
  return scope
}

function genPermission(rng: () => number, manyRoles: boolean, stats: IStats): AccessControl.IPermission {
  const roll = rng()
  if (roll < 0.15) {
    stats.wildcardPerm++
    if (!manyRoles) {
      return randBool(rng)
        ? { action: pick(rng, WILDCARD_ACTIONS), resource: pick(rng, RESOURCES) }
        : { action: pick(rng, ACTIONS), resource: pick(rng, WILDCARD_RESOURCES) }
    }
    const side = randInt(rng, 0, 2)
    if (side === 2) stats.doubleWildcardPerm++
    const wildcard = {
      action: side === 1 ? pick(rng, ACTIONS) : pick(rng, WILDCARD_ACTIONS),
      resource: side === 0 ? pick(rng, RESOURCES) : pick(rng, NESTED_WILDCARD_RESOURCES),
    }
    const scope = randBool(rng, 0.3) ? { scope: genScope(rng, manyRoles, stats) } : {}
    if (randBool(rng)) return { ...wildcard, ...scope }
    stats.conditionedWildcardPerm++
    return { ...wildcard, ...scope, conditions: genConditions(rng, manyRoles, stats) }
  }
  const base = { action: pick(rng, ACTIONS), resource: pick(rng, RESOURCES) }
  if (roll < 0.35) {
    stats.scopedPerm++
    return { ...base, scope: genScope(rng, manyRoles, stats) }
  }
  if (roll < 0.5) {
    stats.conditionedPerm++
    return { ...base, conditions: genConditions(rng, manyRoles, stats) }
  }
  if (roll < 0.56) {
    stats.scopedPerm++
    stats.conditionedPerm++
    return { ...base, conditions: genConditions(rng, manyRoles, stats), scope: genScope(rng, manyRoles, stats) }
  }
  return base
}

/** Roles with chains, diamonds and (10% of catalogs) a cycle, which both walkers must cut identically. */
function genRoles(rng: () => number, count: number, manyRoles: boolean, stats: IStats): AccessControl.IRole[] {
  const ids = Array.from({ length: count }, (_, i) => {
    const odd = manyRoles && randBool(rng, 0.05)
    if (odd) stats.oddRoleId++
    return odd ? `$role-${i}` : `role-${i}`
  })
  const roles: AccessControl.IRole[] = ids.map((id, idx) => {
    const permissions = Array.from({ length: randInt(rng, 0, 3) }, () => genPermission(rng, manyRoles, stats))
    const role: AccessControl.IRole = { id, name: id, permissions }
    const priors = ids.slice(0, idx)
    let out = role
    if (priors.length >= 2 && randBool(rng, 0.25)) {
      stats.diamondInherits++
      out = { ...out, inherits: pickN(rng, priors, 2) }
    } else if (priors.length > 0 && randBool(rng, 0.35)) {
      out = { ...out, inherits: [pick(rng, priors)] }
    }
    if (randBool(rng, 0.12)) {
      stats.roleLevelScope++
      out = { ...out, scope: genScope(rng, manyRoles, stats) }
    }
    return out
  })

  // A real cycle (role-0 <-> last role). An adapter can return this unvalidated, so both walkers must terminate.
  if (count >= 2 && randBool(rng, 0.1)) {
    stats.cyclicInherits++
    const last = roles[count - 1]!
    roles[0] = { ...roles[0]!, inherits: [last.id] }
    roles[count - 1] = { ...last, inherits: [...(last.inherits ?? []), roles[0]!.id] }
  }
  return roles
}

function genRule(rng: () => number, id: string, manyRoles: boolean, stats: IStats): AccessControl.IRule {
  const wildcard = randBool(rng, 0.22)
  if (wildcard) stats.wildcardRulePattern++
  const priorityRoll = rng()
  let priority = randInt(rng, 0, 5)
  if (priorityRoll < 0.05) {
    stats.nonFinitePriority++
    priority = Number.NaN
  }
  return {
    actions: wildcard && randBool(rng) ? [pick(rng, WILDCARD_ACTIONS)] : pickN(rng, ACTIONS, randInt(rng, 1, 2)),
    conditions: genConditions(rng, manyRoles, stats),
    effect: pick(rng, ['allow', 'deny'] as const),
    id,
    priority,
    resources: wildcard && randBool(rng) ? [pick(rng, WILDCARD_RESOURCES)] : pickN(rng, RESOURCES, randInt(rng, 1, 2)),
  }
}

function genPolicy(
  rng: () => number,
  id: string,
  roleIds: readonly string[],
  manyRoles: boolean,
  stats: IStats,
): AccessControl.IPolicy {
  let algorithm: AccessControl.CombiningAlgorithm = pick(rng, ALGORITHMS)
  if (randBool(rng, 0.06)) {
    stats.unknownAlgorithm++
    // An unknown algorithm: both paths must treat it as Indeterminate, never as a permissive default.
    algorithm = 'bogus-algorithm' as AccessControl.CombiningAlgorithm
  }
  const rules = Array.from({ length: randInt(rng, 1, 3) }, (_, i) => genRule(rng, `${id}-r${i}`, manyRoles, stats))
  const policy: AccessControl.IPolicy = { algorithm, id, name: id, rules }

  const shape = rng()
  if (shape < 0.18 && roleIds.length > 0) {
    stats.roleTargetedPolicy++
    return { ...policy, targets: { roles: pickN(rng, roleIds, randInt(rng, 1, Math.min(3, roleIds.length))) } }
  }
  if (shape < 0.3) {
    stats.literalTargetedPolicy++
    return { ...policy, targets: { actions: pickN(rng, ACTIONS, randInt(rng, 1, 3)) } }
  }
  if (shape < 0.4) {
    stats.literalTargetedPolicy++
    return { ...policy, targets: { resources: pickN(rng, RESOURCES, randInt(rng, 1, 3)) } }
  }
  if (shape < 0.5) {
    stats.wildcardTargetedPolicy++
    // A wildcard in `targets` makes the whole policy residual; a literal target does not.
    return randBool(rng)
      ? { ...policy, targets: { actions: [pick(rng, WILDCARD_ACTIONS)] } }
      : { ...policy, targets: { resources: [pick(rng, WILDCARD_RESOURCES)] } }
  }
  if (shape < 0.58 && roleIds.length > 0) {
    stats.roleTargetedPolicy++
    stats.literalTargetedPolicy++
    return {
      ...policy,
      targets: {
        actions: pickN(rng, ACTIONS, 2),
        roles: pickN(rng, roleIds, 1),
      },
    }
  }
  return policy
}

interface IGeneratedConfig {
  roles: AccessControl.IRole[]
  policies: AccessControl.IPolicy[]
  assignments: Record<string, string[]>
  scopedAssignments: Array<{ subjectId: string; role: string; scope: string }>
  attributes: Record<string, IamPrimitives.Attributes>
  policyCombine: AccessControl.PolicyCombine
  defaultEffect: AccessControl.Effect
  scopeMode: 'flat' | 'hierarchical'
  scopeCombine: 'union' | 'override'
  roleCount: number
}

function genConfig(rng: () => number, i: number, sweep: ISweep, stats: IStats): IGeneratedConfig {
  const roleCount = sweep.roleCounts[i % sweep.roleCounts.length]!
  stats.roleCounts.set(roleCount, (stats.roleCounts.get(roleCount) ?? 0) + 1)
  const roles = genRoles(rng, roleCount, sweep.manyRoles, stats)
  const roleIds = roles.map((r) => r.id)

  const policies = Array.from({ length: randInt(rng, 0, 4) }, (_, idx) =>
    genPolicy(rng, `policy-${idx}`, roleIds, sweep.manyRoles, stats),
  )

  const assignments: Record<string, string[]> = {}
  const scopedAssignments: Array<{ subjectId: string; role: string; scope: string }> = []
  const attributes: Record<string, IamPrimitives.Attributes> = {}
  for (const sid of SUBJECT_IDS) {
    const most = sweep.manyRoles && randBool(rng, 0.33) ? roleIds.length : Math.min(3, roleIds.length)
    const n = roleIds.length === 0 ? 0 : randInt(rng, 0, most)
    if (n > 32) stats.heldOver32++
    assignments[sid] = n === 0 ? [] : pickN(rng, roleIds, n)
    if (roleIds.length > 0 && randBool(rng, 0.3)) {
      stats.scopedAssignment++
      // No `''`: the store schema forbids a blank assignment scope, and a sibling suite replays these into Postgres.
      const scope = pick(
        rng,
        SCOPES.filter((s) => s.length > 0),
      )
      scopedAssignments.push({ role: pick(rng, roleIds), scope, subjectId: sid })
    }
    attributes[sid] = {
      active: randBool(rng, 0.7),
      // Oversized on purpose: the `matches` operator throws above 2048 units.
      blob: 'a'.repeat(3000),
      dept: pick(rng, DEPTS),
      level: randInt(rng, 0, 5),
      tags: pickN(rng, TAGS, randInt(rng, 0, 2)),
    }
  }

  const policyCombine: AccessControl.PolicyCombine = randBool(rng) ? 'and' : 'allow-overrides'
  if (policyCombine === 'allow-overrides') stats.combineAllowOverrides++
  const defaultEffect: AccessControl.Effect = randBool(rng, 0.3) ? 'allow' : 'deny'
  if (defaultEffect === 'allow') stats.defaultAllow++
  const scopeMode = randBool(rng, 0.4) ? 'hierarchical' : 'flat'
  if (scopeMode === 'hierarchical') stats.hierarchicalMode++

  return {
    assignments,
    attributes,
    defaultEffect,
    policies,
    policyCombine,
    roleCount,
    roles,
    scopeCombine: randBool(rng, 0.25) ? 'override' : 'union',
    scopedAssignments,
    scopeMode,
  }
}

/**
 * Puts every literal grant on one action and resource, and gives a condition to those that ask nothing. Spread over the
 * whole vocabulary, one person almost never holds two grants on the same pair of which only the second applies.
 * Some rules then name a wildcard next to something literal, and some roles inherit one that nobody defined first.
 */
function crowd(rng: () => number, cfg: IGeneratedConfig, stats: IStats): IGeneratedConfig {
  const roles = cfg.roles.map((role) => ({
    ...role,
    inherits: role.inherits && randBool(rng, 0.3) ? ['nobody', ...role.inherits] : role.inherits,
    permissions: role.permissions.map((perm) => ({
      conditions: perm.scope === undefined ? randomCondition(rng, stats) : undefined,
      ...perm,
      action: perm.action.includes('*') ? perm.action : 'read',
      resource: perm.resource.includes('*') ? perm.resource : 'post',
    })),
  }))
  const policies = cfg.policies.map((policy) => ({
    ...policy,
    rules: policy.rules.map((rule) => ({
      ...rule,
      actions: randBool(rng, 0.2) ? [...rule.actions, pick(rng, WILDCARD_ACTIONS)] : rule.actions,
      resources: randBool(rng, 0.2) ? [...rule.resources, pick(rng, WILDCARD_RESOURCES)] : rule.resources,
    })),
  }))
  return { ...cfg, policies, roles }
}

interface IGeneratedRequest {
  subjectId: string
  action: string
  resourceType: string
  resourceId?: string
  resourceAttributes: IamPrimitives.Attributes
  scope?: string
}

function genRequest(rng: () => number, manyRoles: boolean): IGeneratedRequest {
  const subjectId = pick(rng, SUBJECT_IDS)
  const action = randBool(rng, 0.85) ? pick(rng, ACTIONS) : `unknown-action-${randInt(rng, 0, 5)}`
  const resourceRoll = rng()
  const resourceType =
    resourceRoll < 0.12
      ? `org.team.${randInt(rng, 0, 3)}` // deeper than any literal - exercises hierarchical matching
      : resourceRoll < 0.22
        ? `unknown-resource-${randInt(rng, 0, 5)}`
        : pick(rng, RESOURCES)
  const ownerId = randBool(rng, 0.4) ? subjectId : pick(rng, SUBJECT_IDS)
  return {
    action,
    resourceAttributes: { ownerId, status: pick(rng, ['active', 'archived'] as const) },
    resourceId: randBool(rng, 0.3) ? `res-${randInt(rng, 0, 4)}` : undefined,
    resourceType,
    scope: randBool(rng, 0.45) ? pick(rng, manyRoles ? ODD_REQUEST_SCOPES : SCOPES) : undefined,
    subjectId,
  }
}

async function buildAdapter(cfg: IGeneratedConfig): Promise<IamMemoryAdapter> {
  const adapter = new IamMemoryAdapter({
    assignments: cfg.assignments,
    attributes: cfg.attributes,
    policies: cfg.policies,
    roles: cfg.roles,
  })
  for (const a of cfg.scopedAssignments) await adapter.assignRole(a.subjectId, a.role, a.scope)
  return adapter
}

/** Records the compiled table's shape, so catalog variety is asserted on structure rather than generator intent. */
function recordTableShape(cfg: IGeneratedConfig, stats: IStats): void {
  const table = compileTable(cfg.roles, cfg.policies, cfg.policyCombine, cfg.scopeMode)
  for (let i = 0; i < table.kind.length; i++) {
    if (table.kind[i] === CellKind.NONE) continue
    if (table.kind[i] === CellKind.CONST_ALLOW) stats.constAllowCells++
    else if (table.kind[i] === CellKind.CONST_DENY) stats.constDenyCells++
    else stats.dynamicCells++
  }
  for (const byRole of table.rbacDynamic) if (byRole !== undefined) stats.rbacDynamicCells++
  stats.residualPolicies += table.residualPolicies.length
}

function repro(i: number, iterSeed: number, cfg: IGeneratedConfig, extra: unknown): string {
  return [
    `VERDICT MISMATCH at iteration ${i} (SEED=${hex(SEED)}, iterSeed=${hex(iterSeed)}).`,
    `Replay with DUCKIAM_VERDICT_SEED=${SEED} and read iteration ${i}.`,
    `policyCombine=${cfg.policyCombine} defaultEffect=${cfg.defaultEffect} scopeMode=${cfg.scopeMode} scopeCombine=${cfg.scopeCombine}`,
    `roles: ${JSON.stringify(cfg.roles)}`,
    `policies: ${JSON.stringify(cfg.policies)}`,
    `assignments: ${JSON.stringify(cfg.assignments)}`,
    `scopedAssignments: ${JSON.stringify(cfg.scopedAssignments)}`,
    `attributes: ${JSON.stringify(cfg.attributes, (k, v) => (k === 'blob' ? '<3000 chars>' : v))}`,
    `case: ${JSON.stringify(extra)}`,
  ].join('\n')
}

// NOTE: this marker is the authoritative detector. Comparing `can()` with `check().allowed` misses the
// table-denies direction, since development's disagreement throw fails closed to `allowed: false`.
const DISAGREE_MARKER = 'compiled table and interpreter disagree'

describe('E2E verdict parity: compiled table vs interpreter over generated catalogs', { timeout: 600_000 }, () => {
  it.each(SWEEPS)(`agrees across $configs generated catalogs, $name (SEED=${hex(SEED)})`, async (sweep) => {
    const stats = newStats()
    const disagreements: string[] = []
    const mismatches: string[] = []
    // Set per request, so an out-of-band disagreement (console.error, onError) is reported with its repro.
    let context = () => 'no request in flight'

    const realWarn = console.warn
    const realError = console.error
    let warnCount = 0
    console.warn = () => {
      warnCount++
    }
    console.error = (...args: unknown[]) => {
      const text = args.map((a) => String(a)).join(' ')
      if (text.includes(DISAGREE_MARKER)) disagreements.push(`${text}\n${context()}`)
      else realError(...args)
    }

    try {
      for (let i = 0; i < sweep.configs; i++) {
        const iterSeed = seedFor(SEED, i)
        const rng = mulberry32(iterSeed)
        const spread = genConfig(rng, i, sweep, stats)
        const cfg = sweep.crowded ? crowd(rng, spread, stats) : spread
        recordTableShape(cfg, stats)

        const common = {
          allowFailOpen: cfg.defaultEffect === 'allow',
          defaultEffect: cfg.defaultEffect,
          policyCombine: cfg.policyCombine,
          scopeCombine: cfg.scopeCombine,
          scopeMode: cfg.scopeMode,
        }
        // Whether each answer is an allow that rests on `defaultEffect`, which the answer itself does not show.
        const failOpen: Record<AccessControl.Mode, boolean[]> = { development: [], production: [] }
        const onMetrics = (e: IamEngineTypes.IMetricsEvent): void => void failOpen[e.mode].push(e.failOpen)
        const production = new IamEngine({
          adapter: await buildAdapter(cfg),
          ...common,
          hooks: { onMetrics },
          mode: 'production',
        })
        const development = new IamEngine({
          adapter: await buildAdapter(cfg),
          ...common,
          hooks: {
            onError: (err) => {
              if (hasIamErrorCode(err, 'IAM_ENGINE_INTERPRETER_DISAGREEMENT')) {
                disagreements.push(`${err.meta.detail}\n${context()}`)
              }
            },
            onMetrics,
          },
          mode: 'development',
        })

        const requests = Array.from({ length: REQUESTS_PER_CONFIG }, () => {
          const request = genRequest(rng, sweep.manyRoles)
          return sweep.crowded && randBool(rng, 0.8) ? { ...request, action: 'read', resourceType: 'post' } : request
        })
        for (const [ri, r] of requests.entries()) {
          const resource = { attributes: r.resourceAttributes, id: r.resourceId, type: r.resourceType }
          context = () => repro(i, iterSeed, cfg, { kind: 'can/check', request: r, requestIndex: ri })
          const prod = await production.can(r.subjectId, r.action, resource, undefined, r.scope)
          const dev = await development.check(r.subjectId, r.action, resource, undefined, r.scope)
          stats.comparisons++
          if (prod) stats.allow++
          else stats.deny++

          // A swallowed disagreement throw shows as `failure: 'evaluation'`; record it even when the booleans agree.
          if (dev.failure === 'evaluation') {
            mismatches.push(repro(i, iterSeed, cfg, { kind: 'dev-evaluation-failure', request: r, requestIndex: ri }))
          }
          if (prod !== dev.allowed) {
            mismatches.push(
              repro(i, iterSeed, cfg, {
                devReason: dev.reason,
                devResult: dev.allowed,
                kind: 'can/check',
                prodResult: prod,
                request: r,
                requestIndex: ri,
              }),
            )
          }

          // `explain()` walks the policies on its own, so it is a third evaluator.
          if (ri < EXPLAINED_PER_CONFIG) {
            context = () => repro(i, iterSeed, cfg, { kind: 'explain()', request: r, requestIndex: ri })
            let explained: boolean
            try {
              explained = (await development.explain(r.subjectId, r.action, resource, undefined, r.scope)).decision
                .allowed
            } catch {
              // A refusal is the fail-closed answer, so it only disagrees when `check()` allowed.
              explained = false
            }
            stats.comparisons++
            if (explained !== dev.allowed) {
              mismatches.push(
                repro(i, iterSeed, cfg, {
                  devReason: dev.reason,
                  devResult: dev.allowed,
                  explainResult: explained,
                  kind: 'explain()',
                  request: r,
                  requestIndex: ri,
                }),
              )
            }
          }
        }

        // permissions() batch: same catalog, the other public entry point.
        const batch = requests.slice(0, 4).map((r) => ({
          action: r.action,
          resource: r.resourceType,
          resourceId: r.resourceId,
          // A permission key has no spelling for `null`.
          scope: r.scope ?? undefined,
        }))
        const subjectId = pick(rng, SUBJECT_IDS)
        const prodMap = await production.permissions(subjectId, batch)
        for (const c of batch) {
          context = () => repro(i, iterSeed, cfg, { check: c, kind: 'permissions()', subjectId })
          const devDecision = await development.check(
            subjectId,
            c.action,
            { attributes: {}, id: c.resourceId, type: c.resource },
            undefined,
            c.scope,
          )
          const key = iamBuildPermissionKey(c.action, c.resource, c.resourceId, c.scope)
          stats.comparisons++
          if (prodMap[key]) stats.allow++
          else stats.deny++
          if (prodMap[key] !== devDecision.allowed) {
            mismatches.push(
              repro(i, iterSeed, cfg, {
                check: c,
                devResult: devDecision.allowed,
                kind: 'permissions()',
                prodResult: prodMap[key],
                subjectId,
              }),
            )
          }
        }

        stats.failOpenAllow += failOpen.production.filter(Boolean).length
        if (failOpen.production.join() !== failOpen.development.join()) {
          mismatches.push(repro(i, iterSeed, cfg, { ...failOpen, batch, kind: 'failOpen', requests }))
        }

        production.dispose()
        development.dispose()
      }
    } finally {
      console.warn = realWarn
      console.error = realError
    }

    // Guard against a green differential over trivial catalogs: assert table structure and verdict spread.
    expect(stats.comparisons).toBeGreaterThanOrEqual(sweep.configs * (REQUESTS_PER_CONFIG + 4))
    expect(stats.allow).toBeGreaterThan(stats.comparisons * 0.05)
    expect(stats.deny).toBeGreaterThan(stats.comparisons * 0.05)
    for (const count of sweep.roleCounts) expect(stats.roleCounts.get(count) ?? 0).toBeGreaterThan(0)
    const mustBeNonZero: Array<keyof IStats> = [
      'combineAllowOverrides',
      'conditionedPerm',
      'constAllowCells',
      'constDenyCells',
      'cyclicInherits',
      'deepCondition',
      'defaultAllow',
      'diamondInherits',
      'dynamicCells',
      'emptyAnyCondition',
      'failOpenAllow',
      'hierarchicalMode',
      'literalTargetedPolicy',
      'nonFinitePriority',
      'rbacDynamicCells',
      'residualPolicies',
      'roleLevelScope',
      'roleTargetedPolicy',
      'scopedAssignment',
      'scopedPerm',
      'throwingOperator',
      'unknownAlgorithm',
      'unknownGroupKey',
      'unknownOperator',
      'wildcardPerm',
      'wildcardRulePattern',
      'wildcardTargetedPolicy',
      ...(sweep.manyRoles
        ? ([
            'conditionedWildcardPerm',
            'doubleWildcardPerm',
            'groupedCondition',
            'heldOver32',
            'oddRoleId',
            'oddScope',
          ] as const)
        : []),
    ]
    for (const key of mustBeNonZero) {
      const value = stats[key]
      expect(typeof value === 'number' ? value : 0, `generator never produced "${key}"`).toBeGreaterThan(0)
    }
    // A fail-open defaultEffect warns, so zero means the stub never ran.
    expect(warnCount).toBeGreaterThan(0)

    // One sample per distinct shape, so a frequent divergence cannot hide a rarer one.
    const byShape = new Map<string, { count: number; sample: string }>()
    for (const d of disagreements) {
      const m = /table=(\w+), interpreter=(\w+) \(interpreter reason: ([^)]*)/.exec(d)
      const shape = m ? `table=${m[1]} interpreter=${m[2]} :: ${m[3]!.replace(/"[^"]*"/g, '"X"')}` : d.slice(0, 120)
      const seen = byShape.get(shape)
      if (seen) seen.count++
      else byShape.set(shape, { count: 1, sample: d })
    }
    const report = [...byShape]
      .sort((a, b) => b[1].count - a[1].count)
      .slice(0, 3)
      .map(([shape, v]) => `### ${v.count}x ${shape}\n${v.sample}`)
      .join('\n\n')
    expect(report, `table/interpreter disagreement (${disagreements.length} hits, ${byShape.size} shapes)`).toEqual('')
    expect(mismatches.slice(0, 3).join('\n===\n'), 'production/development verdict mismatch').toEqual('')
  })

  it("production still refuses policyCombine 'first-applicable' at construction", () => {
    // Why the sweep only varies 'and' / 'allow-overrides'.
    expect(
      () =>
        new IamEngine({
          adapter: new IamMemoryAdapter({}),
          mode: 'production',
          policyCombine: 'first-applicable',
        }),
    ).toThrow('IAM_ENGINE_POLICY_COMBINE_INCOMPATIBLE')
  })
})
