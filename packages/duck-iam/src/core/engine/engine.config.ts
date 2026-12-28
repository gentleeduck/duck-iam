import { type IamKnownOptions, type IamOptionsProblem, iamOptionsProblem, iamReadOptions } from '../config/read-options'
import { throwIamError } from '../errors'
import type { AccessControl } from '../types'
import type { IamEngineTypes } from './engine.types'

/** Every option of {@link IamEngineTypes.IConfig}: what the engine reads, and so all a config may hold. */
const CONFIG_KEYS: IamKnownOptions<IamEngineTypes.IConfig> = {
  adapter: true,
  adapterTimeoutMs: true,
  allowFailOpen: true,
  cacheTTL: true,
  defaultEffect: true,
  hookTimeoutMs: true,
  hooks: true,
  invalidator: true,
  maxCacheSize: true,
  maxConcurrentSubjectLoads: true,
  maxPolicies: true,
  maxRoles: true,
  mode: true,
  policyCombine: true,
  scopeCombine: true,
  scopeMode: true,
}

/** Whether `key` is an option of {@link IamEngineTypes.IConfig}, for a refusal that finds one where it does not go. */
export function isEngineOption(key: string): boolean {
  return Object.hasOwn(CONFIG_KEYS, key)
}

/** Every hook of {@link IamEngineTypes.IHooks}. */
const HOOK_KEYS: IamKnownOptions<IamEngineTypes.IHooks> = {
  afterEvaluate: true,
  beforeEvaluate: true,
  onDeny: true,
  onError: true,
  onMetrics: true,
  onMutation: true,
  onPolicyError: true,
}

/**
 * The engine's own copy of `input`: each option read once by name, wherever `input` holds it, and `hooks` checked.
 * SECURITY: a spread of `input` kept only its own enumerable keys, so a config built from a class with getters, or
 * from `Object.create(defaults)`, lost `scopeCombine`, `hooks`, `invalidator` and `cacheTTL`, and each default left
 * in place could widen access; a misspelt key, or a hook at the top level, was ignored the same way. So was a misspelt
 * hook, or a hook that is no function, and the deny it was meant to feed never came. The copy is also what
 * `withTransaction` builds each transaction's engine from, so a field changed on `input` later reaches neither.
 * NOTE: the hooks object is kept, not copied: the engine reads each hook from it at the call, as before.
 *
 * @throws `IAM_ENGINE_INVALID_CONFIG` for a config that is not an object (`field: 'config'`), an option the engine
 *   does not read (`field` the key, `nearest` the option it was most likely meant as, `'hooks'` for a hook), hooks
 *   that are not an object (`field: 'hooks'`), a hook the engine does not call (`field: 'hooks.<key>'`, with
 *   `nearest`), or a hook that is neither a function nor `undefined` (`field: 'hooks.<key>'`).
 */
export function readEngineConfig<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
  TMode extends AccessControl.Mode,
>(
  input: IamEngineTypes.IConfig<TAction, TResource, TRole, TScope, TMode>,
): IamEngineTypes.IConfig<TAction, TResource, TRole, TScope, TMode> {
  const config = iamReadOptions<IamEngineTypes.IConfig<TAction, TResource, TRole, TScope, TMode>>(
    input,
    CONFIG_KEYS,
    refuseConfig,
  )
  assertHooks(config.hooks)
  return config
}

function refuseConfig(problem: IamOptionsProblem): never {
  if (problem.reason === 'not-an-object') {
    return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
      constraint: 'an object of engine options',
      field: 'config',
      got: problem.got,
    })
  }
  if (Object.hasOwn(HOOK_KEYS, problem.key)) {
    return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
      constraint: `a hook, which goes inside hooks: { ${problem.key} }`,
      field: problem.key,
      got: 'unknown option',
      nearest: 'hooks',
    })
  }
  return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
    constraint: 'an option IamEngineTypes.IConfig declares',
    field: problem.key,
    got: 'unknown option',
    ...(problem.nearest !== undefined && { nearest: problem.nearest }),
  })
}

/**
 * Refuses hooks the engine cannot call. `null` is no hooks, as `undefined` is.
 * NOTE: each hook is a function, so a method a hooks class defines is a hook, and one with another name is refused.
 */
function assertHooks(hooks: unknown): void {
  if (hooks === undefined || hooks === null) return
  const problem = iamOptionsProblem(hooks, HOOK_KEYS, { methodsAreOptions: true })
  if (problem?.reason === 'not-an-object') {
    throwIamError('IAM_ENGINE_INVALID_CONFIG', {
      constraint: 'an object of hook functions',
      field: 'hooks',
      got: problem.got,
    })
  }
  if (problem !== undefined) {
    throwIamError('IAM_ENGINE_INVALID_CONFIG', {
      constraint: 'a hook IamEngineTypes.IHooks declares',
      field: `hooks.${problem.key}`,
      got: 'unknown hook',
      ...(problem.nearest !== undefined && { nearest: problem.nearest }),
    })
  }
  // Read as the engine reads them at the call, by name.
  const byName = hooks as Record<string, unknown>
  for (const key in HOOK_KEYS) {
    if (!Object.hasOwn(HOOK_KEYS, key)) continue
    const hook = byName[key]
    if (hook === undefined || typeof hook === 'function') continue
    throwIamError('IAM_ENGINE_INVALID_CONFIG', {
      constraint: 'a function, or undefined',
      field: `hooks.${key}`,
      got: describe(hook),
    })
  }
}

/** `value`, which is no function, as a refusal names it. */
function describe(value: unknown): string {
  if (value === null) return 'null'
  if (Array.isArray(value)) return 'an array'
  return typeof value === 'object' ? 'an object' : `a ${typeof value}`
}

/** Latched per process, as the development-mode warning is: every `withTransaction` builds an engine of its own. */
let failOpenWarned = false

/**
 * Announces `defaultEffect: 'allow'` once per process, even with the opt-in, so a log search for fail-open configs
 * finds it, and not once per transaction, which buried other warnings.
 */
export function warnFailOpenOnce(): void {
  if (failOpenWarned) return
  failOpenWarned = true
  console.warn(
    "[@gentleduck/iam:engine] engine configured with defaultEffect: 'allow' (fail-open). Every request with no " +
      'applicable policy will be allowed. Reported once per process.',
  )
}

/** @internal Test seam: the fail-open warning is latched for the process. */
export function _resetFailOpenWarning(): void {
  failOpenWarned = false
}
