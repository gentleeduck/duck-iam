import { iamRegisterSharedCache } from '../../shared/shared-caches'
import { throwIamError } from '../errors'
import { type IamPrimitives, type IamRequest, iamIsAttributeValue } from '../types'

/** Top-level path prefixes accepted by {@link resolve}. */
export const ALLOWED_ROOTS: ReadonlySet<string> = new Set(['subject', 'resource', 'environment'])

/**
 * Property names refused at any segment, so such a path is rejected once at parse time rather than walked per request.
 * SECURITY: prototype-pollution guard; exported so the validator's `isResolvablePath` refuses exactly this set.
 */
export const BLOCKED_SEGMENTS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype'])

/** Cap on path-segment caches (~200 bytes an entry, so ~2 MB worst case); evicts in insertion order (FIFO). */
export const PATH_CACHE_MAX = 10_000

/**
 * Process-wide path-segment cache, used when no per-instance cache is passed.
 * NOTE: multi-tenant deployments should pass per-Engine caches so tenants cannot evict each other.
 */
export const pathCache = new Map<string, string[] | null>()

/** Clears the process-wide path cache, e.g. periodically to bound one tenant's eviction influence. */
export function clearPathCache(): void {
  pathCache.clear()
}
iamRegisterSharedCache(clearPathCache)

function rememberPath(cache: Map<string, string[] | null>, path: string, value: string[] | null): string[] | null {
  if (cache.size >= PATH_CACHE_MAX) {
    const oldest = cache.keys().next().value
    if (oldest !== undefined) cache.delete(oldest)
  }
  cache.set(path, value)
  return value
}

/**
 * Whether `path` has an empty segment, such as `resource.attributes.tenant.` or `subject..id`, which {@link resolve}
 * reads as nothing.
 */
export function hasEmptySegment(path: string): boolean {
  return path === '' || path.startsWith('.') || path.endsWith('.') || path.includes('..')
}

/**
 * Splits and validates a dot-path, memoizing the result.
 * Returns `null` for paths with an unknown root, a blocked segment or an empty one.
 * SECURITY: an empty segment read a key named '', which the request supplies, so the request chose what the path read.
 * No policy needs a field named '', and a condition on such a field is Indeterminate (see `evalCondition`).
 */
function getSegments(path: string, cache: Map<string, string[] | null> = pathCache): string[] | null {
  const cached = cache.get(path)
  if (cached !== undefined) return cached

  const segments = path.split('.')

  if (!segments[0] || !ALLOWED_ROOTS.has(segments[0])) return rememberPath(cache, path, null)

  for (const seg of segments) {
    if (seg === '' || BLOCKED_SEGMENTS.has(seg)) return rememberPath(cache, path, null)
  }

  return rememberPath(cache, path, segments)
}

/** Whether every field of `value` is its own: it is no instance of a class, and nothing was planted above it. */
export function isPlain(value: object): boolean {
  return Object.getPrototypeOf(value) === Object.prototype
}

/**
 * What `node` holds under `key`: a field of its own, or a getter of its class, as the models of an ORM have them.
 * What every object inherits, and a method, is none.
 * SECURITY: throws for any other inherited value. A request body with a `__proto__` key can put one there, so it must
 * not grant, and the app reads it, so it must not be missing from a deny.
 */
export function readField(node: object, key: string, path: string): unknown {
  if (Object.hasOwn(node, key)) return Reflect.get(node, key)
  let proto: object | null = Object.getPrototypeOf(node)
  while (proto !== null && proto !== Object.prototype) {
    const field = Object.getOwnPropertyDescriptor(proto, key)
    if (field?.get !== undefined) return Reflect.get(node, key)
    if (field !== undefined) {
      if (field.value == null || typeof field.value === 'function') return undefined
      throwIamError('IAM_VALIDATION_FAILED', {
        issues: [`\`${path}\` reads a field that is inherited`],
        kind: 'request',
      })
    }
    proto = Object.getPrototypeOf(proto)
  }
  return undefined
}

/**
 * Resolves a dot-path field against an {@link IamRequest.IAccessRequest}.
 * SECURITY: reads what an object holds itself, and the getters of its class. Nothing else that is inherited.
 * @param request - The access request providing root data.
 * @param path - Dot-path starting with an allowed root, or the `action` / `scope` shorthand.
 * @param caches - Optional per-Engine path-segment cache; falls back to the module-global one.
 * @returns The resolved attribute value, or `null` when the path is invalid, missing or off-contract.
 * @throws `IAM_VALIDATION_FAILED` when the path leads to a value that is inherited, or reads below a value that is there
 * and is no object, such as text.
 */
export function resolve(
  request: IamRequest.IAccessRequest,
  path: string,
  caches?: { path?: Map<string, string[] | null> },
): IamPrimitives.AttributeValue {
  const node = resolveHeld(request, path, caches)
  // NOTE: anything off-contract resolves to `null`; adapters can pass nested objects, `Date`s and functions that
  // {@link iamIsAttributeValue} refuses. A condition reads such a field through `resolveHeld`, which tells it apart.
  return iamIsAttributeValue(node) ? node : null
}

/**
 * What the request holds at `path`, whatever it is, or `null` when the path is invalid or missing.
 * SECURITY: for the conditions alone. A `Date` there is present, and reading it as missing let `deletedAt not_exists`
 * allow a deleted row.
 * @throws `IAM_VALIDATION_FAILED` when the path leads to a value that is inherited, or reads below a value that is there
 * and is no object, such as text.
 */
export function resolveHeld(
  request: IamRequest.IAccessRequest,
  path: string,
  caches?: { path?: Map<string, string[] | null> },
): unknown {
  if (path === 'action') return request.action
  if (path === 'scope') return request.scope ?? null

  // Per-Engine path cache when supplied, module-global fallback otherwise.
  const segments = getSegments(path, caches?.path)
  if (!segments) return null

  let node: unknown = request

  for (let i = 0; i < segments.length; i++) {
    if (node == null) return null
    if (typeof node !== 'object') refuseReadBelow(path, segments, i, node)
    node = readField(node, segments[i] as string, path)
  }
  return node ?? null
}

/**
 * Throws `IAM_VALIDATION_FAILED` for a path that reads below `node`, a value that is there and is no object, at
 * `segments[i - 1]`.
 * SECURITY: read as missing, a record that arrived as JSON text turned off every deny on a field inside it, and the
 * request chooses how it sends one. A missing or `null` parent is still missing.
 */
function refuseReadBelow(path: string, segments: readonly string[], i: number, node: unknown): never {
  const kind = typeof node === 'string' ? 'text' : `a ${typeof node}`
  throwIamError('IAM_VALIDATION_FAILED', {
    issues: [
      `\`${path}\` reads below \`${segments.slice(0, i).join('.')}\`, which is ${kind} and not an object; parse it before the check`,
    ],
    kind: 'request',
  })
}

/**
 * Exact match, or `pattern` ending in one of `wildcardSuffixes` and `value` starting with everything before its
 * trailing `*`. Shared by {@link matchesAction}, {@link matchesResource} and {@link matchesResourceHierarchical},
 * which differ only in which suffix(es) count as wildcard-enabling.
 */
function matchesWithWildcardSuffix(pattern: string, value: string, wildcardSuffixes: readonly string[]): boolean {
  if (pattern === '*') return true
  if (pattern === value) return true

  // The separator comes from the pattern, so e.g. a dot-pattern only matches dot-style values and vice versa.
  if (wildcardSuffixes.some((suffix) => pattern.endsWith(suffix))) {
    const prefix = pattern.slice(0, -1) // includes the trailing separator
    return value.startsWith(prefix)
  }

  return false
}

/** Whether a request action matches a rule pattern: `*` matches all, `posts:*` matches `posts:read`. */
export function matchesAction(pattern: string, action: string): boolean {
  return matchesWithWildcardSuffix(pattern, action, [':*'])
}

/** Whether a resource type matches a pattern. Bare is literal; a `:*` / `.*` suffix matches everything under it. */
export function matchesResource(pattern: string, resourceType: string): boolean {
  return matchesWithWildcardSuffix(pattern, resourceType, [':*', '.*'])
}

/**
 * Dot-notation resource match: `*` is global, `prefix.*` matches the subtree, anything else is literal.
 * A strict subset of {@link matchesResource}, which the engine uses everywhere; this one ignores `':*'`.
 */
export function matchesResourceHierarchical(pattern: string, resourceType: string): boolean {
  return matchesWithWildcardSuffix(pattern, resourceType, ['.*'])
}

/**
 * Whether a request scope matches a rule's pattern: `undefined` / `null` / `'*'` match any scope, else exact match.
 * SECURITY: `''` is an ordinary scope value, never a wildcard.
 */
export function matchesScope(pattern: string | undefined | null, scope: string | undefined | null): boolean {
  // Explicit checks, not truthiness: an empty pattern read as global would grant across every scope.
  if (pattern === undefined || pattern === null || pattern === '*') return true
  if (scope === undefined || scope === null) return false
  return pattern === scope
}
