import { throwIamError } from '../errors'

/** The builder methods that take a scope, as `IAM_BUILDER_ARGUMENT_INVALID` names them. */
export type ScopeMethod =
  | 'RoleBuilder.scope'
  | 'RoleBuilder.grantScoped'
  | 'RuleBuilder.forScope'
  | 'When.scope'
  | 'When.scopes'

/**
 * Throws `IAM_BUILDER_ARGUMENT_INVALID` when a scope handed to a builder is no text, as one read from a row that lacks
 * it is.
 * SECURITY: a role-level or permission-level scope of `undefined` is left out, so the role was held in every scope, and
 * a condition `scope eq null` holds for every request that names no scope. `grant(action, resource, scope?)` is not
 * asked: there a missing scope is documented to mean global. An empty text is left to the validator, as `grant` does.
 */
export function assertScopeText(method: ScopeMethod, scopes: readonly unknown[]): void {
  for (const scope of scopes) {
    if (typeof scope === 'string') continue
    throwIamError('IAM_BUILDER_ARGUMENT_INVALID', {
      got: scope === null ? 'null' : typeof scope,
      method,
      reason: 'not-text',
    })
  }
}

/**
 * Throws `IAM_BUILDER_ARGUMENT_INVALID` for a `'*'` among the types handed to `When.resourceType`.
 * SECURITY: a condition compares, so `resource.type in ['*']` matched only the type named `*`, and a deny written with
 * it never fired. Read as "any type" it could only be left out, which changes what an `or` or a `not` it sits in means:
 * `or(o => o.resourceType('*').role('admin'))` would become "admin only". Leaving it out of the rule says "any type".
 */
export function refuseWildcardType(types: readonly string[]): void {
  if (!types.includes('*')) return
  throwIamError('IAM_BUILDER_ARGUMENT_INVALID', { got: '*', method: 'When.resourceType', reason: 'wildcard' })
}
