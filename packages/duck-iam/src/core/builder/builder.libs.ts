import { throwIamError } from '../errors'
import type { AccessControl } from '../types'

/**
 * Marks a `RuleBuilder` of any copy of the package, as `When` is marked.
 * SECURITY: `instanceof` knows only this copy's class. `PolicyBuilder.rule()` took a builder of another copy, from a
 * second install or the other of the ESM and CJS builds, for none, and built the unconfigured one it handed out
 * instead of the rule returned.
 */
export const RULE_BUILDER_BRAND: unique symbol = Symbol.for('@gentleduck/iam:rule-builder')

/** Whether `value` is a `RuleBuilder` of this copy of the package or of any other that marks it with the brand. */
export function isRuleBuilder(value: unknown): value is { build(): AccessControl.IRule } {
  return value !== null && typeof value === 'object' && Reflect.get(value, RULE_BUILDER_BRAND) === true
}

/** The builder methods that take a scope, as `IAM_BUILDER_ARGUMENT_INVALID` names them. */
export type ScopeMethod =
  | 'RoleBuilder.scope'
  | 'RoleBuilder.grantScoped'
  | 'RuleBuilder.forScope'
  | 'When.scope'
  | 'When.scopes'

/** The `When` methods that take a role id, an attribute key or a resource type, as `IAM_BUILDER_ARGUMENT_INVALID` names them. */
export type WhenTextMethod = 'When.role' | 'When.roles' | 'When.attr' | 'When.resourceAttr' | 'When.env'

/**
 * Throws `IAM_BUILDER_ARGUMENT_INVALID` when a role id handed to `When.role` or `When.roles` is no text.
 * SECURITY: `subject.roles contains null` holds for nobody, so a deny written with an id read from a row that lacks it
 * never fired, while `When.scope(null)` was refused. An empty text is left to the validator, as a scope is.
 */
export function assertRoleText(method: 'When.role' | 'When.roles', ids: readonly unknown[]): void {
  for (const id of ids) {
    if (typeof id !== 'string') throwNotText(method, id)
  }
}

/**
 * Throws `IAM_BUILDER_ARGUMENT_INVALID` when an attribute key handed to `When.attr`, `When.resourceAttr` or `When.env`
 * is no text, or empty text.
 * SECURITY: the key is written into the path, so `attr(undefined, ...)` read `subject.attributes.undefined` and
 * `env(42, ...)` read `environment.42`, fields nobody sets, and a deny written with them never fired.
 */
export function assertAttributeKey(method: 'When.attr' | 'When.resourceAttr' | 'When.env', key: unknown): void {
  if (typeof key !== 'string') throwNotText(method, key)
  if (key === '') throwIamError('IAM_BUILDER_ARGUMENT_INVALID', { got: 'empty text', method, reason: 'not-text' })
}

function throwNotText(method: ScopeMethod | WhenTextMethod, value: unknown): never {
  return throwIamError('IAM_BUILDER_ARGUMENT_INVALID', {
    got: value === null ? 'null' : typeof value,
    method,
    reason: 'not-text',
  })
}

/**
 * Throws `IAM_BUILDER_ARGUMENT_INVALID` when a scope handed to a builder is no text, as one read from a row that lacks
 * it is.
 * SECURITY: a role-level or permission-level scope of `undefined` is left out, so the role was held in every scope, and
 * a condition `scope eq null` holds for every request that names no scope. `grant(action, resource, scope?)` is not
 * asked: there a missing scope is documented to mean global. An empty text is left to the validator, as `grant` does.
 */
export function assertScopeText(method: ScopeMethod, scopes: readonly unknown[]): void {
  for (const scope of scopes) {
    if (typeof scope !== 'string') throwNotText(method, scope)
  }
}

/**
 * Throws `IAM_BUILDER_ARGUMENT_INVALID` for a type holding `'*'` among the types handed to `When.resourceType`: `'*'`,
 * or a pattern such as `'billing:*'`.
 * SECURITY: a condition compares, so `resource.type in ['*']` matched only the type named `*`, and a deny written with
 * it never fired. Read as "any type" it could only be left out, which changes what an `or` or a `not` it sits in means:
 * `or(o => o.resourceType('*').role('admin'))` would become "admin only". Leaving it out of the rule says "any type",
 * and `.of('billing:*')` on the rule says every billing type.
 */
export function refuseWildcardType(types: readonly unknown[]): void {
  const wild = types.find((type) => typeof type === 'string' && type.includes('*'))
  if (wild === undefined) return
  throwIamError('IAM_BUILDER_ARGUMENT_INVALID', { got: String(wild), method: 'When.resourceType', reason: 'wildcard' })
}

/**
 * Throws `IAM_BUILDER_ARGUMENT_INVALID` for a `'*'` among the scopes or role ids handed to a `When` method.
 * SECURITY: `scope eq '*'` and `subject.roles contains '*'` compare text, so they held only for the scope or the role
 * named `*`, and a deny written with them never fired. `.forScope('*')` on a rule is how to say every scope.
 */
export function refuseWildcardId(
  method: 'When.scope' | 'When.scopes' | 'When.role' | 'When.roles',
  ids: readonly unknown[],
): void {
  if (!ids.includes('*')) return
  throwIamError('IAM_BUILDER_ARGUMENT_INVALID', { got: '*', method, reason: 'wildcard' })
}
