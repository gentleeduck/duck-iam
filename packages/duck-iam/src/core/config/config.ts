import { PolicyBuilder, RoleBuilder, RuleBuilder, When } from '../builder'
import type { IamEngineTypes } from '../engine'
import { IamEngine } from '../engine'
import { isEngineOption } from '../engine/engine.config'
import { throwIamError } from '../errors'
import type { AccessControl, DotPath, IamClient } from '../types'
import { validatePolicy, validateRoles } from '../validate'
import type { IamConfig } from './config.types'
import { type IamKnownOptions, type IamOptionsProblem, iamReadOptions } from './read-options'

/** Every key of {@link IamConfig.IAccessConfigInput}. */
const INPUT_KEYS: IamKnownOptions<IamConfig.IAccessConfigInput<readonly string[], readonly string[]>> = {
  actions: true,
  context: true,
  resources: true,
  roles: true,
  scopes: true,
}

/**
 * SECURITY: an engine option written here, such as `scopeCombine: 'override'`, was ignored, and the engine kept the
 * default, which hands a subject every ancestor scope's roles. A misspelt key was ignored the same way.
 */
function refuseInput(problem: IamOptionsProblem): never {
  if (problem.reason === 'not-an-object') {
    return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
      constraint: 'an object with actions and resources',
      field: 'createIam',
      got: problem.got,
    })
  }
  return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
    constraint: isEngineOption(problem.key)
      ? 'an engine option, which goes to createEngine, not createIam'
      : 'a key createIam reads: actions, resources, scopes, roles or context',
    field: problem.key,
    got: 'unknown option',
    ...(problem.nearest !== undefined && { nearest: problem.nearest }),
  })
}

/**
 * Creates a type-safe access configuration: the primary entry point for duck-iam.
 *
 * @template TActions   - Tuple of action strings, declared `as const`.
 * @template TResources - Tuple of resource strings, declared `as const`.
 * @template TRoles     - Tuple of role ID strings, declared `as const`.
 * @template TScopes    - Tuple of scope strings, declared `as const`.
 * @template TContext   - Shape of the evaluation context for typed dot-paths.
 *
 * @param input - Your permission schema: actions, resources, and optionally scopes, roles, and context.
 * @returns A typed {@link IamConfig.IAccessConfig} with constrained builder methods.
 * @throws `IAM_ENGINE_INVALID_CONFIG` when `input` is not an object, or holds a key other than those five, such as an
 *   engine option, which goes to `createEngine`. `field` names the key, and `nearest` the one it was most likely
 *   meant as.
 *
 * @example
 * ```ts
 * const access = createIam({
 *   actions: ['create', 'read', 'update', 'delete'] as const,
 *   resources: ['post', 'comment', 'user'] as const,
 *   roles: ['viewer', 'editor', 'admin'] as const,
 *   context: {} as unknown as AppContext,
 * })
 *
 * // All builders are now type-safe:
 * access.defineRole('viewer').grant('read', 'post')   // OK
 * access.defineRole('viewer').grant('raed', 'post')   // compile error
 * ```
 */
export function createIam<
  const TActions extends readonly string[],
  const TResources extends readonly string[],
  const TRoles extends readonly string[] = readonly string[],
  const TScopes extends readonly string[] = readonly string[],
  TContext extends object = DotPath.IDefaultContext,
>(
  given: IamConfig.IAccessConfigInput<TActions, TResources, TRoles, TScopes, TContext>,
): IamConfig.IAccessConfig<TActions[number], TResources[number], TRoles[number], TScopes[number], TContext> {
  // Read once, by name, so a getter is read as it was here and a later change to `given` reaches nothing.
  const input = iamReadOptions<IamConfig.IAccessConfigInput<TActions, TResources, TRoles, TScopes, TContext>>(
    given,
    INPUT_KEYS,
    refuseInput,
  )
  type TAction = TActions[number]
  type TResource = TResources[number]
  type TRole = TRoles[number]
  type TScope = TScopes[number]

  return {
    actions: input.actions,
    resources: input.resources,
    scopes: input.scopes ?? [],
    roles: input.roles ?? [],

    defineRole: (id: TRole) => new RoleBuilder<TAction, TResource, TRole, TScope, TContext>(id),

    definePolicy: (id: string) => new PolicyBuilder<TAction, TResource, TRole, TScope, TContext>(id),

    defineRule: (id: string) => new RuleBuilder<TAction, TResource, TScope, TRole, TContext>(id),

    when: () => new When<TAction, TResource, TRole, TScope, TContext>(),

    createEngine: <TMode extends AccessControl.Mode = 'production'>(
      config: IamEngineTypes.IConfig<TAction, TResource, TRole, TScope, TMode>,
    ) => new IamEngine<TAction, TResource, TRole, TScope, TMode>(config),

    checks: <const T extends readonly IamClient.IPermissionCheck<TAction, TResource, TScope>[]>(checks: T) => checks,

    // Pass the declared vocabulary, so a grant that can never match a request is reported.
    validateRoles: (roles: readonly AccessControl.IRole[]) =>
      validateRoles(roles, { actions: input.actions, resources: input.resources, scopes: input.scopes }),

    // Same vocabulary pass `validateRoles` gets: a rule naming an undeclared action matches nothing.
    validatePolicy: (policy: unknown) =>
      validatePolicy(policy, { actions: input.actions, resources: input.resources, roles: input.roles ?? [] }),
  }
}
