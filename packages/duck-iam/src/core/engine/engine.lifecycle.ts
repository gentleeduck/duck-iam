// Boot, health and dispose helpers, testable without an engine.

import { throwIamError } from '../errors'
import { toErrorMessage } from '../errors/normalize'
import type { AccessControl } from '../types'
import type { IamValidate } from '../validate/validate.types'
import { aggregateCacheHitRate, type IIamCachesForStats, statsSnapshot } from './engine.stats'
import type { IamEngineTypes } from './engine.types'

/**
 * Probes the adapter and reports health with the cache hit rate. `adapterLatencyMs` is liveness, not performance.
 * NOTE: a failed probe returns `ok: false` instead of throwing, so a load balancer gets an answer it can act on.
 */
export async function runHealthCheck(
  caches: IIamCachesForStats,
  probe: () => Promise<void>,
): Promise<IamEngineTypes.IHealth> {
  const t0 = performance.now()
  let adapter: 'ok' | 'fail' = 'ok'
  let lastError: string | undefined
  try {
    await probe()
  } catch (err) {
    adapter = 'fail'
    lastError = toErrorMessage(err)
  }
  const s = statsSnapshot(caches)
  const { rate } = aggregateCacheHitRate(s)
  return {
    ok: adapter === 'ok',
    adapter,
    cacheHitRate: rate,
    adapterLatencyMs: Math.round(performance.now() - t0),
    ...(lastError !== undefined && { lastError }),
  }
}

/** At most this many offending rows are named in the preload error; the count is always exact. */
const PRELOAD_REPORT_LIMIT = 10

/**
 * Gets ready what every check needs, plus the lazily imported validator when it is asked for.
 * Runs everything concurrently to move first-request latency into startup.
 * SECURITY: with `loadValidator`, every stored policy and role is validated and a failure throws. Nothing else checks
 * a row seeded into a memory adapter or read by an adapter of your own. Most bad rows deny every request they cover,
 * but a deny that reads an empty field never fires.
 */
export async function preloadEngine(args: {
  loadForChecks: () => Promise<void>
  loadPolicies: () => Promise<readonly AccessControl.IPolicy[]>
  loadRoles: () => Promise<readonly AccessControl.IRole[]>
  loadValidator: boolean
}): Promise<void> {
  const ready = args.loadForChecks()
  const [policies, roles, validate] = await Promise.all([
    args.loadPolicies(),
    args.loadValidator ? args.loadRoles() : undefined,
    args.loadValidator ? import('../validate') : undefined,
    // It stops at the first row it cannot read. The validators name all of them, so they have their say first.
    ready.catch(() => {}),
  ])
  if (validate !== undefined && roles !== undefined) {
    assertValidRows([
      ...policies.map((row, i) => ({ name: nameOf('policy', row, i), result: validate.validatePolicy(row) })),
      ...roles.map((row, i) => ({ name: nameOf('role', row, i), result: validate.validateRole(row) })),
    ])
  }
  await ready
}

/** How the preload error names a stored row, which may be anything. */
function nameOf(kind: 'policy' | 'role', row: { readonly id: string } | null, index: number): string {
  return typeof row?.id === 'string' ? `${kind} "${row.id}"` : `${kind} at index ${index}`
}

/** Throws `IAM_ENGINE_PRELOAD_VALIDATION_FAILED` when a row has an error, with every reason it is refused for. */
function assertValidRows(rows: readonly { readonly name: string; readonly result: IamValidate.IResult }[]): void {
  const problems = rows
    .filter(({ result }) => !result.valid)
    .map(({ name, result }) => {
      const errors = result.issues.filter((issue) => issue.type === 'error')
      return `${name}: ${errors.map((issue) => issue.message).join('; ')}`
    })
  if (problems.length === 0) return
  throwIamError('IAM_ENGINE_PRELOAD_VALIDATION_FAILED', {
    count: problems.length,
    problems: problems.slice(0, PRELOAD_REPORT_LIMIT),
  })
}

/**
 * Unsubscribes from the invalidator and returns the cleared handle to store back.
 * NOTE: a throw is reported rather than raised, so it cannot mask the reason for shutting down - but never
 * dropped: a teardown that failed may leave the subscription delivering into an engine already released.
 */
export function disposeInvalidator(invalidatorUnsub: (() => void) | null): { unsub: (() => void) | null } {
  if (invalidatorUnsub) {
    try {
      invalidatorUnsub()
    } catch (err) {
      try {
        console.warn(
          '[@gentleduck/iam:engine] the invalidator teardown threw; this engine may keep receiving invalidations ' +
            `after being released. (${toErrorMessage(err)})`,
        )
      } catch {}
    }
  }
  return { unsub: null }
}
