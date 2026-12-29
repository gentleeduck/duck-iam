import { throwIamValidationFailed } from '../errors'
import type { AccessControl, DotPath } from '../types'
import { validatePolicy } from '../validate'
import { isRuleBuilder } from './builder.libs'
import { RuleBuilder } from './rule'

/**
 * Chainable builder for an ABAC {@link AccessControl.IPolicy}: time windows, geo-fencing, maintenance guards.
 * `.algorithm()` resolves conflicts between its rules; {@link AccessControl.PolicyCombine} merges policies.
 * WARN: a policy votes on every request one of its rules is about, and denies the ones it allows nothing for. Under the
 * default `'and'`, a policy of deny rules alone denies every request they cover, even one a role grants, so give each
 * deny an allow where it does not hold.
 *
 * @template TAction   - Union of valid action strings.
 * @template TResource - Union of valid resource strings.
 * @template TRole     - Union of valid role strings.
 * @template TScope    - Union of valid scope strings.
 * @template TContext  - Shape of the full evaluation context for typed dot-paths.
 *
 * @example
 * ```typescript
 * import { definePolicy } from '@gentleduck/iam'
 *
 * // No writes on weekends, written as an allow on weekdays: the policy covers these writes and allows them only from
 * // Monday to Friday, so it denies the weekend and a check that carries no dayOfWeek.
 * const weekdayWrites = definePolicy('weekday-writes')
 *   .name('Writes on weekdays only')
 *   .version(1)
 *   .algorithm('deny-overrides')
 *   .rule('allow-weekday-writes', r => r
 *     .allow()
 *     .on('create', 'update', 'delete')
 *     .of('post', 'comment')
 *     .when(w => w.env('dayOfWeek', 'in', [1, 2, 3, 4, 5]))
 *   )
 *   .build()
 * ```
 */
export class PolicyBuilder<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
  TContext extends object = DotPath.IDefaultContext,
> {
  private _id: string
  private _name: string
  private _description?: string
  private _algorithm: AccessControl.CombiningAlgorithm = 'deny-overrides'
  private _rules: AccessControl.IRule<TAction, TResource>[] = []
  private _targets?: AccessControl.IPolicy<TAction, TResource, TRole>['targets']
  private _version?: number

  constructor(id: string) {
    this._id = id
    this._name = id
  }

  /** Sets the display name; defaults to the policy ID. */
  name(n: string): this {
    this._name = n
    return this
  }

  /** Sets the description. */
  desc(d: string): this {
    this._description = d
    return this
  }

  /** Sets a version number for tracking changes. */
  version(v: number): this {
    this._version = v
    return this
  }

  /**
   * Sets how conflicts between this policy's rules resolve; defaults to `'deny-overrides'`.
   * See {@link AccessControl.CombiningAlgorithm} for what each algorithm does.
   */
  algorithm(a: AccessControl.CombiningAlgorithm): this {
    this._algorithm = a
    return this
  }

  /**
   * Limits the policy to requests matching all given targets; any other request skips its rules entirely.
   *
   * @example
   * ```typescript
   * definePolicy('write-restrictions')
   *   .target({
   *     actions: ['create', 'update', 'delete'],
   *     resources: ['post', 'comment'],
   *   })
   * ```
   */
  target(t: NonNullable<AccessControl.IPolicy<TAction, TResource, TRole>['targets']>): this {
    this._targets = t
    return this
  }

  /**
   * Adds a rule built by an inline {@link RuleBuilder} callback.
   *
   * @example
   * ```typescript
   * definePolicy('published-posts')
   *   .rule('read-published', r => r
   *     .allow()
   *     .on('read')
   *     .of('post')
   *     .when(w => w.resourceAttr('status', 'eq', 'published'))
   *   )
   * ```
   */
  rule(
    id: string,
    fn: (
      r: RuleBuilder<TAction, TResource, TScope, TRole, TContext>,
    ) => RuleBuilder<TAction, TResource, TScope, TRole, TContext, any>,
  ): this {
    // Honour a different returned builder, of any copy of the package, as the condition callbacks do. An unconfigured
    // one throws in `build()`.
    const builder = new RuleBuilder<TAction, TResource, TScope, TRole, TContext>(id)
    const returned = fn(builder)
    const rule = isRuleBuilder(returned) ? returned.build() : builder.build()
    this._rules.push(rule as AccessControl.IRule<TAction, TResource>)
    return this
  }

  /**
   * Adds a pre-built {@link AccessControl.IRule}, e.g. one from `defineRule`.
   *
   * @example
   * ```typescript
   * import { defineRule } from '@gentleduck/iam'
   *
   * const readPosts = defineRule('read-posts').allow().on('read').of('post').build()
   * const denyDrafts = defineRule('deny-drafts')
   *   .deny()
   *   .on('read')
   *   .of('post')
   *   .when(w => w.resourceAttr('status', 'eq', 'draft'))
   *   .build()
   *
   * // deny-overrides: a draft is denied, and every other post is read.
   * definePolicy('post-access').addRule(readPosts).addRule(denyDrafts)
   * ```
   */
  addRule(rule: AccessControl.IRule<TAction, TResource>): this {
    this._rules.push(rule)
    return this
  }

  /**
   * Returns the plain {@link AccessControl.IPolicy}, ready for an adapter or the engine.
   *
   * @throws If the policy fails validation
   */
  build(): AccessControl.IPolicy<TAction, TResource, TRole> {
    // Omit unset optional keys instead of writing `undefined`: memory keeps such a key and JSON-backed stores
    // drop it, so the same policy would read back unequal.
    const policy: AccessControl.IPolicy<TAction, TResource, TRole> = {
      id: this._id,
      name: this._name,
      ...(this._description === undefined ? {} : { description: this._description }),
      ...(this._version === undefined ? {} : { version: this._version }),
      algorithm: this._algorithm,
      rules: [...this._rules],
      ...(this._targets === undefined ? {} : { targets: this._targets }),
    }
    // Validate here too: saving straight to an adapter skips `engine.admin.savePolicy`'s validator.
    const result = validatePolicy(policy)
    if (!result.valid) throwIamValidationFailed('policy', result.issues)
    return policy
  }
}

/**
 * Creates a {@link PolicyBuilder}; `id` doubles as the default name.
 * With `createIam`, use `access.definePolicy()` for typed actions, resources and roles.
 *
 * @template TAction   - Union of valid action strings.
 * @template TResource - Union of valid resource strings.
 * @template TRole     - Union of valid role strings.
 * @template TScope    - Union of valid scope strings.
 * @template TContext  - Shape of the full evaluation context for typed dot-paths.
 *
 * @example
 * ```typescript
 * import { definePolicy } from '@gentleduck/iam'
 *
 * // Writes only while the maintenance flag is off, written as an allow: a check during maintenance, or one that
 * // carries no flag, is denied.
 * const maintenanceMode = definePolicy('maintenance-mode')
 *   .name('Maintenance Mode')
 *   .desc('Allow writes only when the maintenance flag is off')
 *   .algorithm('deny-overrides')
 *   .rule('allow-writes', r => r
 *     .allow()
 *     .on('create', 'update', 'delete')
 *     .of('post', 'comment')
 *     .when(w => w.env('maintenanceMode', 'eq', false))
 *   )
 *   .build()
 * ```
 */
export const definePolicy = <
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
  TContext extends object = DotPath.IDefaultContext,
>(
  id: string,
) => new PolicyBuilder<TAction, TResource, TRole, TScope, TContext>(id)
