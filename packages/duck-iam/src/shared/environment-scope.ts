import { throwIamError } from '../core/errors'

/**
 * Refuses an environment that holds a scope. Every server integration runs it on the settled environment, just before
 * the engine is asked.
 * SECURITY: the scope is its own argument, as in `engine.can(subject, action, resource, environment, scope)`. One put
 * in the environment is read by no grant and no rule on `scope`, so the check ran unscoped, and a deny the scope
 * carried was lost. The engine itself does not refuse one: the environment is the app's own bag, and a condition may
 * read `environment.scope` on purpose. Allocation-free, as it runs on every check.
 * @throws `IAM_VALIDATION_FAILED`.
 */
export function refuseScopeInEnvironment(environment: unknown): void {
  if (typeof environment === 'object' && environment !== null && Reflect.get(environment, 'scope') !== undefined) {
    throwIamError('IAM_VALIDATION_FAILED', {
      kind: 'request',
      issues: ['environment.scope: the scope is its own argument, not an environment key; pass it as scope'],
    })
  }
}
