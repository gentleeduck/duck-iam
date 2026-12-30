import { throwIamError } from '../errors'
import { textCondition } from '../rbac/rbac.libs'
import type { AccessControl, DotPath, IamPrimitives } from '../types'
import {
  assertAttributeKey,
  assertRoleText,
  assertScopeText,
  refuseWildcardId,
  refuseWildcardType,
} from './builder.libs'

/**
 * Shape of the callback passed to `When.and`/`.or`/`.not`, `RuleBuilder.when`/`.whenAny` and
 * `RoleBuilder.grantWhen`: takes the nested builder and returns the one to read conditions from.
 */
export type WhenGroupFn<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
  TContext extends object = DotPath.IDefaultContext,
  TActiveResource extends string = string,
> = (
  w: When<TAction, TResource, TRole, TScope, TContext, TActiveResource>,
) => When<TAction, TResource, TRole, TScope, TContext, TActiveResource>

/**
 * Chainable condition builder passed to `RuleBuilder.when`, `RuleBuilder.whenAny` and
 * `RoleBuilder.grantWhen`. `buildAll`/`buildAny`/`buildNone` emit the AND/OR/NOT group.
 *
 * @example
 * ```ts
 * // Inside a rule
 * defineRule('expense.approve')
 *   .allow()
 *   .on('approve').of('expense')
 *   .when(w => w
 *     .attr('department', 'eq', 'engineering')
 *     .resourceAttr('amount', 'lte', 10_000)
 *   )
 *
 * // Nested OR inside an AND
 * defineRule('post.edit')
 *   .allow()
 *   .on('update').of('post')
 *   .when(w => w
 *     .or(o => o.isOwner().role('admin'))
 *     .env('time', 'gte', 9)
 *   )
 * ```
 *
 * @template TAction         - Union of valid action strings
 * @template TResource       - Union of valid resource strings
 * @template TRole           - Union of valid role ID strings
 * @template TScope          - Union of valid scope strings
 * @template TContext        - Shape of the full evaluation context for typed dot-paths
 * @template TActiveResource - Resource narrowed by the parent `RuleBuilder.of()` (typed `resourceAttr`)
 */
export class When<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
  TContext extends object = DotPath.IDefaultContext,
  TActiveResource extends string = string,
> {
  private _items: Array<AccessControl.ICondition | AccessControl.IConditionGroup> = []

  /** Appends one condition or group, once no nested callback of this builder is running. */
  private _add(item: AccessControl.ICondition | AccessControl.IConditionGroup): void {
    this._refuseInUse()
    this._items.push(item)
  }

  /**
   * Throws while one of this builder's nested callbacks runs, which should reach only the builder it was handed.
   * SECURITY: a condition added to this builder from there lands beside the group instead of in it, so
   * `.not((n) => (w.isOwner(), n))` built "owner and not nothing", a deny that fires for the owner alone.
   */
  private _refuseInUse(): void {
    if (IN_USE.has(this)) throwIamError('IAM_BUILDER_WHEN_CALLBACK_INVALID', { got: 'When', reason: 'builder-in-use' })
  }

  /**
   * Appends a raw condition. `field` is a typed dot-path into `TContext`; `value` is inferred from it, except that
   * any string is accepted, since it may be a `$`-path. Omit `value` for `exists`.
   *
   * @example
   * ```ts
   * w.check('subject.attributes.status', 'eq', 'banned') // OK
   * w.check('subject.attributes.status', 'eq', 5)        // ERROR if 'status' is not a number
   * w.check('subject.attributes.age', 'eq', 30)          // ERROR if 'age' not in type
   * ```
   */
  check<P extends DotPath.FlexibleDotPaths<TContext>>(
    field: P,
    op: AccessControl.Operator,
    value?: DotPath.FieldValue<TContext, P> | DotPath.FlexibleDollarPaths<TContext>,
  ): this {
    this._add({ field, operator: op, value })
    return this
  }

  /** Asserts `field == value`. */
  eq<P extends DotPath.FlexibleDotPaths<TContext>>(
    field: P,
    value: DotPath.FieldValue<TContext, P> | DotPath.FlexibleDollarPaths<TContext>,
  ): this {
    this._add({ field, operator: 'eq', value })
    return this
  }

  /** Asserts `field != value`. */
  neq<P extends DotPath.FlexibleDotPaths<TContext>>(
    field: P,
    value: DotPath.FieldValue<TContext, P> | DotPath.FlexibleDollarPaths<TContext>,
  ): this {
    this._add({ field, operator: 'neq', value })
    return this
  }

  /**
   * Asserts `field` is one of `values`, or for a list field that it shares one. An empty list matches nothing.
   * Each element is the field's own type, with no `$`-path: a list is compared as given, so a `$`-path in it is that
   * text, never the value it names. Compare with a request value through `eq` or `check`, as `eq(field, '$path')`.
   * Up to 6.0.0 the list offered `$`-paths, and a deny written with one never matched.
   */
  in<P extends DotPath.FlexibleDotPaths<TContext>>(field: P, values: Array<DotPath.ListValue<TContext, P>>): this {
    this._add({ field, operator: 'in', value: values as IamPrimitives.AttributeValue })
    return this
  }

  /** Asserts the array at `field` contains `value`, e.g. `w.contains('subject.roles', 'admin')`. */
  contains<P extends DotPath.FlexibleDotPaths<TContext>>(field: P, value: string): this {
    this._add({ field, operator: 'contains', value })
    return this
  }

  /** Asserts `field` is defined and non-null. */
  exists<P extends DotPath.FlexibleDotPaths<TContext>>(field: P): this {
    this._add({ field, operator: 'exists' })
    return this
  }

  /** Asserts `field > value`. */
  gt<P extends DotPath.FlexibleDotPaths<TContext>>(field: P, value: number): this {
    this._add({ field, operator: 'gt', value })
    return this
  }

  /** Asserts `field >= value`. */
  gte<P extends DotPath.FlexibleDotPaths<TContext>>(field: P, value: number): this {
    this._add({ field, operator: 'gte', value })
    return this
  }

  /** Asserts `field < value`. */
  lt<P extends DotPath.FlexibleDotPaths<TContext>>(field: P, value: number): this {
    this._add({ field, operator: 'lt', value })
    return this
  }

  /** Asserts `field <= value`. */
  lte<P extends DotPath.FlexibleDotPaths<TContext>>(field: P, value: number): this {
    this._add({ field, operator: 'lte', value })
    return this
  }

  /** Asserts `field` matches the regular expression source `regex`. */
  matches<P extends DotPath.FlexibleDotPaths<TContext>>(field: P, regex: string): this {
    this._add({ field, operator: 'matches', value: regex })
    return this
  }

  /**
   * Asserts the subject holds `roleId`; same as `w.contains('subject.roles', roleId)` for an id without `$`.
   * SECURITY: the id is text. One that starts with `$` is written as `in [roleId]`, as `rolesToPolicy` writes it, since
   * a `$` value is read as a reference to the request: `role('$scope')` held for whoever has the role named like the
   * scope they asked in.
   */
  role(roleId: TRole): this {
    assertRoleText('When.role', [roleId])
    refuseWildcardId('When.role', [roleId])
    this._add(textCondition('subject.roles', 'contains', roleId))
    return this
  }

  /**
   * Asserts the subject holds at least one of `roleIds`. Throws when called with none, with an id that is no text, or
   * with `'*'`, which a condition compares as text.
   */
  roles(...roleIds: TRole[]): this {
    assertNonEmptyList('roles', roleIds)
    assertRoleText('When.roles', roleIds)
    refuseWildcardId('When.roles', roleIds)
    this._add({ field: 'subject.roles', operator: 'in', value: [...roleIds] })
    return this
  }

  /**
   * Asserts the request scope is `id`, compared as text even when it starts with `$`; see {@link When.role}. Throws for
   * `'*'`: leave the condition out, or use `.forScope('*')` on the rule.
   */
  scope(id: TScope): this {
    assertScopeText('When.scope', [id])
    refuseWildcardId('When.scope', [id])
    this._add(textCondition('scope', 'eq', id))
    return this
  }

  /** Asserts the request scope is one of `ids`. Throws when called with none, or with `'*'`. */
  scopes(...ids: TScope[]): this {
    assertNonEmptyList('scopes', ids)
    assertScopeText('When.scopes', ids)
    refuseWildcardId('When.scopes', ids)
    this._add({ field: 'scope', operator: 'in', value: [...ids] })
    return this
  }

  /**
   * Asserts the subject owns the resource: `ownerField` equals `$subject.id`, resolved at evaluation time.
   *
   * @example
   * ```ts
   * w.isOwner() // resource.attributes.ownerId
   * w.isOwner('resource.attributes.createdBy')
   * ```
   */
  isOwner(
    ownerField: DotPath.FlexibleDotPaths<TContext> = 'resource.attributes.ownerId' as DotPath.FlexibleDotPaths<TContext>,
  ): this {
    this._add({ field: ownerField, operator: 'eq', value: '$subject.id' })
    return this
  }

  /**
   * Asserts `resource.type` is one of `types`. Throws when called with none, or with a type holding `'*'`: a condition
   * compares text and cannot say "any type", so leave it out, or name the pattern in the rule's `.of()`.
   */
  resourceType(...types: TResource[]): this {
    assertNonEmptyList('resourceType', types)
    refuseWildcardType(types)
    this._add({ field: 'resource.type', operator: 'in', value: [...types] })
    return this
  }

  /**
   * Asserts on `subject.attributes.<path>`.
   *
   * @example
   * ```ts
   * w.attr('department', 'eq', 'engineering') // subject.attributes.department == 'engineering'
   * ```
   */
  attr<K extends DotPath.SubjectAttrs<TContext> & string>(
    path: K,
    op: AccessControl.Operator,
    value?:
      | DotPath.ConditionValue<TContext, DotPath.AttrValue<DotPath.SubjectAttrShape<TContext>, K>>
      | DotPath.FlexibleDollarPaths<TContext>,
  ): this {
    assertAttributeKey('When.attr', path)
    this._add({ field: `subject.attributes.${path}`, operator: op, value })
    return this
  }

  /**
   * Asserts on `resource.attributes.<path>`, typed by the resource selected with `RuleBuilder.of()`.
   *
   * @example
   * ```ts
   * w.resourceAttr('status', 'eq', 'published') // resource.attributes.status == 'published'
   * ```
   */
  resourceAttr<K extends DotPath.ResolvedResourceAttrPaths<TContext, TActiveResource> & string>(
    path: K,
    op: AccessControl.Operator,
    value?:
      | DotPath.ConditionValue<TContext, DotPath.AttrValue<DotPath.ResolvedResourceAttrs<TContext, TActiveResource>, K>>
      | DotPath.FlexibleDollarPaths<TContext>,
  ): this {
    assertAttributeKey('When.resourceAttr', path)
    this._add({ field: `resource.attributes.${path}`, operator: op, value })
    return this
  }

  /**
   * Asserts on `environment.<path>`, e.g. a time window.
   *
   * @example
   * ```ts
   * w.env('hour', 'gte', 9).env('hour', 'lte', 17) // environment.hour >= 9 AND environment.hour <= 17
   * ```
   */
  env<K extends DotPath.EnvAttrs<TContext> & string>(
    path: K,
    op: AccessControl.Operator,
    value?:
      | DotPath.ConditionValue<TContext, DotPath.AttrValue<DotPath.EnvAttrShape<TContext>, K>>
      | DotPath.FlexibleDollarPaths<TContext>,
  ): this {
    assertAttributeKey('When.env', path)
    this._add({ field: `environment.${path}`, operator: op, value })
    return this
  }

  /**
   * Shared shape of `and`/`or`/`not`: build a fresh nested {@link When} via `fn`, then push whichever
   * group `close` emits from it. Only which terminal `build*` method closes the group differs between the three.
   * SECURITY: routed through `iamChosenWhen`, as `when()`/`whenAny()`/`grantWhen()` are - a callback that
   * returns a different builder than it was given must not silently empty the nested group.
   */
  private buildNested(
    fn: WhenGroupFn<TAction, TResource, TRole, TScope, TContext, TActiveResource>,
    close: (
      w: When<TAction, TResource, TRole, TScope, TContext, TActiveResource>,
    ) => AccessControl.ICondition | AccessControl.IConditionGroup,
  ): this {
    this._refuseInUse()
    const nested = new When<TAction, TResource, TRole, TScope, TContext, TActiveResource>()
    IN_USE.add(this)
    let chosen: When<TAction, TResource, TRole, TScope, TContext, TActiveResource>
    try {
      chosen = iamChosenWhen(nested, fn(nested))
    } finally {
      IN_USE.delete(this)
    }
    this._items.push(close(chosen))
    return this
  }

  /**
   * Appends a nested AND group as a single item.
   *
   * @example
   * ```ts
   * w.and(a => a.attr('tier', 'eq', 'premium').env('region', 'eq', 'us'))
   * ```
   */
  and(fn: WhenGroupFn<TAction, TResource, TRole, TScope, TContext, TActiveResource>): this {
    return this.buildNested(fn, (w) => w.buildAll())
  }

  /**
   * Appends a nested OR group as a single item.
   *
   * @example
   * ```ts
   * w.or(o => o.isOwner().role('admin')) // owner OR admin
   * ```
   */
  or(fn: WhenGroupFn<TAction, TResource, TRole, TScope, TContext, TActiveResource>): this {
    return this.buildNested(fn, (w) => w.buildAny())
  }

  /**
   * Appends a nested NOT group: passes only if none of its conditions hold.
   *
   * @example
   * ```ts
   * w.not(n => n.attr('status', 'eq', 'banned')) // status is NOT 'banned'
   * ```
   */
  not(fn: WhenGroupFn<TAction, TResource, TRole, TScope, TContext, TActiveResource>): this {
    return this.buildNested(fn, (w) => w.buildNone())
  }

  /** Emits a copy of the conditions as `{ all }` (AND); used by `when()` and `grantWhen()`. */
  buildAll(): { readonly all: ReadonlyArray<AccessControl.ICondition | AccessControl.IConditionGroup> } {
    return { all: [...this._items] }
  }

  /** Emits a copy of the conditions as `{ any }` (OR), as `RuleBuilder.whenAny` does. */
  buildAny(): { readonly any: ReadonlyArray<AccessControl.ICondition | AccessControl.IConditionGroup> } {
    return { any: [...this._items] }
  }

  /** Emits a copy of the conditions as `{ none }` (NOT), as {@link When.not} does. */
  buildNone(): { readonly none: ReadonlyArray<AccessControl.ICondition | AccessControl.IConditionGroup> } {
    return { none: [...this._items] }
  }
}

/**
 * Refuses a zero-argument `roles()`, `scopes()` or `resourceType()`, which would build `in: []` and match nothing.
 * SECURITY: on a deny rule that removes the guard. A computed `w.in(field, [])` is left alone.
 */
function assertNonEmptyList(method: 'roles' | 'scopes' | 'resourceType', values: readonly string[]): void {
  if (values.length > 0) return
  throwIamError('IAM_BUILDER_WHEN_EMPTY_LIST', { method })
}

/**
 * The builders one of whose nested `and`/`or`/`not` callbacks is running. Weak, so a builder a callback threw out of
 * is not kept.
 */
const IN_USE = new WeakSet<object>()

/**
 * Marks a {@link When} the same way in every copy of the package: its ESM and its CJS build, or two versions in one app.
 * SECURITY: `instanceof` knows only this copy's class. A builder from another copy was read as no conditions, so the
 * rule or the role permission it was meant to narrow granted everyone.
 */
const WHEN_BRAND: unique symbol = Symbol.for('@gentleduck/iam:when')
Object.defineProperty(When.prototype, WHEN_BRAND, { value: true })

/** Whether `value` is a {@link When} of this copy of the package or of any other that marks it with the brand. */
function isWhen(value: unknown): value is When {
  if (value instanceof When) return true
  return value !== null && typeof value === 'object' && Reflect.get(value, WHEN_BRAND) === true
}

/** What a callback returned, for an error: its type, or its class. */
function describeReturned(value: unknown): string {
  if (value === null) return 'null'
  if (typeof value !== 'object') return typeof value
  if (Array.isArray(value)) return 'an array'
  const name = Reflect.get(value, 'constructor')?.name
  return typeof name === 'string' && name !== '' && name !== 'Object' ? `an object of class ${name}` : 'a plain object'
}

/**
 * Picks the builder a condition callback meant: the returned one when it differs from the one given. A callback that
 * returns nothing, as plain JavaScript may, means the one given.
 * SECURITY: ignoring a returned group leaves `{ all: [] }`, an unconditional grant, so what cannot be read throws: a
 * built group, a rule builder, or a `When` of a copy that predates the brand. A builder still being built around this
 * group, and conditions on both, throw too.
 */
export function iamChosenWhen<W extends { buildAll(): { readonly all: readonly unknown[] } }>(
  given: W,
  returned: unknown,
): W {
  if (returned === undefined || returned === given) return given
  if (!isWhen(returned)) {
    throwIamError('IAM_BUILDER_WHEN_CALLBACK_INVALID', { got: describeReturned(returned), reason: 'not-a-builder' })
  }
  // SECURITY: a builder whose nested callback is running is the one around this group, or one further out. Read as the
  // group, its own conditions were copied into it, so `.not(() => w.isOwner())` built "A and not A".
  if (IN_USE.has(returned)) {
    throwIamError('IAM_BUILDER_WHEN_CALLBACK_INVALID', { got: 'When', reason: 'builder-in-use' })
  }
  if (given.buildAll().all.length > 0) {
    throwIamError('IAM_BUILDER_WHEN_GROUP_CONFLICT')
  }
  // A builder of any copy has the three `build*` methods every caller reads it by.
  return returned as unknown as W
}

/**
 * Creates a standalone {@link When}, e.g. for a reusable condition group shared across rules.
 *
 * @example
 * ```ts
 * import { when } from '@gentleduck/iam'
 *
 * const ownerOrAdmin = when()
 *   .or(o => o.isOwner().role('admin'))
 *   .buildAll()
 * ```
 *
 * @template TAction        - Union of valid action strings
 * @template TResource       - Union of valid resource strings
 * @template TRole           - Union of valid role ID strings
 * @template TScope          - Union of valid scope strings
 * @template TContext        - Shape of the full evaluation context for typed dot-paths
 * @template TActiveResource - Resource narrowed by the parent `RuleBuilder.of()` (typed `resourceAttr`)
 */
export const when = <
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
  TContext extends object = DotPath.IDefaultContext,
  TActiveResource extends string = string,
>() => new When<TAction, TResource, TRole, TScope, TContext, TActiveResource>()
