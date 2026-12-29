// Boot, health and dispose helpers, testable without an engine.

import { iamSteadyNow } from '../../shared/cache'
import { throwIamError } from '../errors'
import { toErrorMessage } from '../errors/normalize'
import type { AccessControl } from '../types'
import type { IamValidate } from '../validate/validate.types'
import { aggregateCacheHitRate, type IIamCachesForStats, statsSnapshot } from './engine.stats'
import type { IamEngineTypes } from './engine.types'

/**
 * Probes the adapter and reports health with the cache hit rate. `adapterLatencyMs` is liveness, not performance.
 * NOTE: a failed probe returns `ok: false` instead of throwing, so a load balancer gets an answer it can act on. Timed
 * with {@link iamSteadyNow}, as a runtime with no `performance`, Next 14.0's middleware among them, has to be.
 */
export async function runHealthCheck(
  caches: IIamCachesForStats,
  probe: () => Promise<void>,
): Promise<IamEngineTypes.IHealth> {
  const t0 = iamSteadyNow()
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
    adapterLatencyMs: Math.round(iamSteadyNow() - t0),
    ...(lastError !== undefined && { lastError }),
  }
}

/** At most this many offending rows are named in the preload error or warning; the count is always exact. */
const PRELOAD_REPORT_LIMIT = 10

/**
 * Gets ready what every check needs, plus the lazily imported validator when it is asked for.
 * Runs everything concurrently to move first-request latency into startup.
 * SECURITY: with `loadValidator`, every stored policy and role is validated, and the roles against each other, and a
 * failure throws. Nothing else checks a row seeded into a memory adapter or read by an adapter of your own. Most bad
 * rows deny every request they cover, but a deny that reads an empty field never fires, and a deny aimed at a role
 * reaches no holder of a child whose `inherits` misspells it. A row with only warnings is named in one console warning.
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
    // Checked one at a time, a role passed whatever was wrong only between roles: a misspelt parent, an id stored
    // twice, a chain longer than the engine follows.
    const across = issuesById(validate.validateRoles(roles).issues)
    const rows: IRowIssues[] = [
      ...policies.map((row, i) => ({ name: nameOf('policy', row, i), issues: validate.validatePolicy(row).issues })),
      ...roles.map((row, i) => ({
        name: nameOf('role', row, i),
        issues: [...validate.validateRole(row).issues, ...takeIssuesOf(across, row)],
      })),
    ]
    assertValidRows(rows)
    reportRowWarnings(rows)
  }
  await ready
}

/** A stored row as the preload reports it, with every issue the validators found on it. */
interface IRowIssues {
  readonly name: string
  readonly issues: readonly IamValidate.IIssue[]
}

/** The issues of a check across roles that name a role, by its id. */
function issuesById(issues: readonly IamValidate.IIssue[]): Map<string, IamValidate.IIssue[]> {
  const byId = new Map<string, IamValidate.IIssue[]>()
  for (const issue of issues) {
    // A role it cannot read is reported by the row's own check already.
    if (issue.roleId === undefined || issue.code === 'INVALID_TYPE') continue
    const listed = byId.get(issue.roleId)
    if (listed === undefined) byId.set(issue.roleId, [issue])
    else listed.push(issue)
  }
  return byId
}

/** The issues of the check across roles for `row`, taken out so a second row with the same id is not given them too. */
function takeIssuesOf(
  across: Map<string, IamValidate.IIssue[]>,
  row: { readonly id: string } | null,
): readonly IamValidate.IIssue[] {
  const id = row?.id
  if (typeof id !== 'string') return []
  const issues = across.get(id)
  if (issues === undefined) return []
  across.delete(id)
  return issues
}

/** How the preload error names a stored row, which may be anything. */
function nameOf(kind: 'policy' | 'role', row: { readonly id: string } | null, index: number): string {
  return typeof row?.id === 'string' ? `${kind} "${row.id}"` : `${kind} at index ${index}`
}

/** Each row with an issue of `type`, as `<name>: <message>; <message>`. */
function rowsWith(rows: readonly IRowIssues[], type: IamValidate.IIssue['type']): string[] {
  const named: string[] = []
  for (const { name, issues } of rows) {
    const messages = issues.filter((issue) => issue.type === type).map((issue) => issue.message)
    if (messages.length > 0) named.push(`${name}: ${messages.join('; ')}`)
  }
  return named
}

/** Throws `IAM_ENGINE_PRELOAD_VALIDATION_FAILED` when a row has an error, with every reason it is refused for. */
function assertValidRows(rows: readonly IRowIssues[]): void {
  const problems = rowsWith(rows, 'error')
  if (problems.length === 0) return
  throwIamError('IAM_ENGINE_PRELOAD_VALIDATION_FAILED', {
    count: problems.length,
    problems: problems.slice(0, PRELOAD_REPORT_LIMIT),
  })
}

/** Names, in one console warning, the stored rows the validators warn about. */
function reportRowWarnings(rows: readonly IRowIssues[]): void {
  const warned = rowsWith(rows, 'warning')
  if (warned.length === 0) return
  const shown = warned.slice(0, PRELOAD_REPORT_LIMIT)
  const more = warned.length - shown.length
  try {
    console.warn(
      `[@gentleduck/iam:engine] preload: ${warned.length} stored ${warned.length === 1 ? 'row has' : 'rows have'} ` +
        `warnings. ${shown.join(' | ')}${more > 0 ? ` | and ${more} more` : ''}`,
    )
  } catch {}
}

/**
 * What a released engine keeps in place of its invalidator: it publishes nothing and receives nothing, and its `status`
 * says so, so `healthCheck` reports `invalidator: { subscribed: false }`.
 * NOTE: `dispose()` leaves checks running. A server that goes on taking requests after it answers from caches no peer's
 * revoke reaches, and its health report looked the same as before.
 */
export function releasedInvalidator<TRole extends string>(): IamEngineTypes.IInvalidator<TRole> {
  return {
    publish: () => {},
    status: () => ({ subscribed: false }),
    subscribe: () => () => {},
  }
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
