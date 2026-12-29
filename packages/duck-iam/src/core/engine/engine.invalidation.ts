// Cache and in-flight invalidation, kept out of the engine class. Each function takes its caches explicitly.

import { iamAsRoleLiteral } from '../../shared/tenant-literals'
import { asKeptAsUtf8, LONE_SURROGATE } from '../../shared/well-formed'
import { toErrorMessage } from '../errors/normalize'
import { addToBucket } from '../evaluate/evaluate.libs'
import type { AccessControl, IamRequest } from '../types'
import { isThenable } from './engine.hooks'
import type { IIamCachesForStats } from './engine.stats'
import type { IamEngineTypes } from './engine.types'

/**
 * How an invalidation tells the peers. `broadcast: false` applies a received event without republishing it.
 * `sent`, when given, collects each publish as a promise that rejects when it failed, in place of reporting it, so a
 * transaction's `flush()` can keep the entry for a retry.
 */
export interface IInvalidateOptions {
  broadcast?: boolean
  sent?: Promise<unknown>[]
}

/** Every cache one engine owns, passed explicitly so each function here is testable on its own. */
export interface IEngineCacheBag<TRole extends string = string> extends IIamCachesForStats {
  inFlight: IEngineInFlightBag
  invalidator?: IamEngineTypes.IInvalidator<TRole>
  /** The engine's own record of the event it is handing its invalidator; see {@link IOwnPublish}. */
  publishing?: IOwnPublish
}

/**
 * The event an engine is handing its invalidator, while `publish` runs, so the engine can tell it from a peer's when the
 * invalidator hands it straight back.
 * NOTE: an invalidator hands what an engine publishes to every engine on it, the publisher included, and the publisher
 * cleared its caches before it published. Applied again, a role's event, with the role list already gone, dropped every
 * cached subject rather than the holders of that role.
 */
export interface IOwnPublish {
  event: object | undefined
}

/**
 * Publishes to the fleet without letting the transport decide a local call's outcome. The local caches are
 * already cleared by the time this runs, so the only thing at stake is whether peers hear about it.
 * SECURITY: a bare `void publish(...)` left a rejection unhandled, which ends the process under Node's default
 * `--unhandled-rejections=throw`, and a synchronous throw propagated out of a write that had already succeeded -
 * on the revocation path, from code an operator supplies.
 */
function publishQuietly<TRole extends string>(
  bag: IEngineCacheBag<TRole>,
  event: IamEngineTypes.IInvalidateEvent<TRole>,
  sent?: Promise<unknown>[],
): void {
  if (sent) {
    sent.push(publishOrReject(bag, event))
    return
  }
  try {
    const result = publishMarked(bag, event)
    if (isThenable(result)) result.then(undefined, (err: unknown) => reportPublishFailure(event, err))
  } catch (err) {
    reportPublishFailure(event, err)
  }
}

/** Hands `event` to the invalidator with `bag.publishing` naming it while `publish` runs; see {@link IOwnPublish}. */
function publishMarked<TRole extends string>(
  bag: IEngineCacheBag<TRole>,
  event: IamEngineTypes.IInvalidateEvent<TRole>,
): unknown {
  const own = bag.publishing
  if (own === undefined) return bag.invalidator?.publish(event)
  const outer = own.event
  own.event = event
  try {
    return bag.invalidator?.publish(event)
  } finally {
    own.event = outer
  }
}

const REPORTED = Symbol.for('@gentleduck/iam:publish-failure-reported')

/**
 * Marks `err` as already reported by the invalidator that rejected with it, so the engine does not warn again.
 * @internal For the shipped invalidators, which report through their own hooks and coalesce their warnings.
 */
export function iamMarkPublishFailureReported(err: Error): Error {
  Object.defineProperty(err, REPORTED, { value: true })
  return err
}

/** One publish as a promise, a synchronous throw included, so its caller decides what a failure means. */
async function publishOrReject<TRole extends string>(
  bag: IEngineCacheBag<TRole>,
  event: IamEngineTypes.IInvalidateEvent<TRole>,
): Promise<unknown> {
  return publishMarked(bag, event)
}

/** Never silent: every peer that missed the event serves the old answer until its own TTL expires. */
function reportPublishFailure(event: { kind: string }, err: unknown): void {
  // The invalidator said so already, through its own hook or its coalesced warning.
  if (typeof err === 'object' && err !== null && (err as { [REPORTED]?: unknown })[REPORTED] === true) return
  try {
    console.warn(
      `[@gentleduck/iam:engine] invalidator.publish(${JSON.stringify(event.kind)}) failed; this instance is ` +
        'up to date but other instances keep their caches until their own TTL expires. ' +
        `(${toErrorMessage(err)})`,
    )
  } catch {}
}

/**
 * The load in flight for one cache key, or `null`.
 * NOTE: a mutable box, not a bare promise, so the loader and an invalidation clear the same slot.
 */
export interface ISingleFlightSlot<T> {
  value: Promise<T> | null
}

/**
 * The single-flight slot for each cache. The role policy needs none, as it is built from the roles in one go.
 * WARN: clearing a cache must clear its slot too, or the in-flight load repopulates it with stale data.
 */
export interface IEngineInFlightBag {
  policies: ISingleFlightSlot<AccessControl.IPolicy[]>
  roles: ISingleFlightSlot<AccessControl.IRole[]>
  merged: ISingleFlightSlot<AccessControl.IPolicy[]>
  subjects: Map<string, Promise<IamRequest.ISubject>>
}

/**
 * Drops every cache and its in-flight slot.
 * `broadcast: false` applies a received event without republishing it, so two engines never bounce it forever.
 */
export function invalidateAll<TRole extends string>(bag: IEngineCacheBag<TRole>, opts: IInvalidateOptions): void {
  bag.policyCache.clear()
  bag.roleCache.clear()
  bag.rbacPolicyCache.clear()
  bag.subjectCache.clear()
  bag.inFlight.policies.value = null
  bag.inFlight.roles.value = null
  bag.inFlight.merged.value = null
  bag.mergedPolicyCache.clear()
  bag.inFlight.subjects.clear()
  if (opts.broadcast !== false && bag.invalidator) {
    publishQuietly(bag, { kind: 'all' }, opts.sent)
  }
}

/**
 * Drops one subject's resolved roles.
 * NOTE: an unusable `subjectId` is ignored, not thrown: it may come from a peer, and an eviction stays quiet.
 * SECURITY: a store that keeps text as UTF-8 reads and writes an id with half of a surrogate pair as its U+FFFD form,
 * so a revoke by such an id took the grant of that form. Its cached check goes too, here and at every peer.
 */
export function invalidateSubject<TRole extends string>(
  bag: IEngineCacheBag<TRole>,
  subjectId: string,
  opts: IInvalidateOptions,
): void {
  if (typeof subjectId !== 'string' || subjectId.length === 0 || subjectId.length > 1024) return
  dropSubject(bag, subjectId, opts)
  if (LONE_SURROGATE.test(subjectId)) dropSubject(bag, asKeptAsUtf8(subjectId), opts)
}

/**
 * Drops every cached subject and every subject load in flight, and tells the peers to as well.
 * SECURITY: for a write to a subject's grants or attributes. A store whose id column ignores case applies a revoke typed
 * `ALICE` to `alice`, and the engine cannot know under which spelling the subject was cached, so no narrower clear is
 * complete.
 * NOTE: publishes `{ kind: 'roles' }`, the one event every version, 6.0.0 included, answers by dropping every subject
 * and no policy. The peers read the role list again with it. Here the role caches are left alone, as such a write
 * changes no role.
 */
export function invalidateEverySubject<TRole extends string>(
  bag: IEngineCacheBag<TRole>,
  opts: IInvalidateOptions,
): void {
  bag.subjectCache.clear()
  bag.inFlight.subjects.clear()
  if (opts.broadcast !== false && bag.invalidator) {
    publishQuietly(bag, { kind: 'roles' }, opts.sent)
  }
}

function dropSubject<TRole extends string>(
  bag: IEngineCacheBag<TRole>,
  subjectId: string,
  opts: IInvalidateOptions,
): void {
  bag.subjectCache.delete(subjectId)
  bag.inFlight.subjects.delete(subjectId)
  if (opts.broadcast !== false && bag.invalidator) {
    publishQuietly(bag, { kind: 'subject', subjectId }, opts.sent)
  }
}

/**
 * Drops the policy caches and the merged view.
 * NOTE: merged is derived from policies plus RBAC; clearing policies without it would keep serving the old set.
 */
export function invalidatePolicies<TRole extends string>(bag: IEngineCacheBag<TRole>, opts: IInvalidateOptions): void {
  bag.policyCache.clear()
  bag.inFlight.policies.value = null
  bag.inFlight.merged.value = null
  bag.mergedPolicyCache.clear()
  if (opts.broadcast !== false && bag.invalidator) {
    publishQuietly(bag, { kind: 'policies' }, opts.sent)
  }
}

/**
 * `roleId` plus every cached role whose `inherits` chain reaches it.
 * SECURITY: a closure cached while `roleId` was missing holds only the roles that reach it, so those must drop too.
 */
function rolesReaching(roles: readonly AccessControl.IRole[], roleId: string): Set<string> {
  const inheritors = new Map<string, string[]>()
  for (const role of roles) {
    // A row that cannot be walked leads nowhere. Throwing here would leave an admin's write half done, and that write
    // may be the one that repairs the row.
    if (!Array.isArray(role?.inherits)) continue
    for (const parent of role.inherits) addToBucket(inheritors, parent, role.id)
  }
  // Walking a Set also visits what is added on the way, so every chain is followed to its end, once.
  const reaching = new Set<string>([roleId])
  for (const current of reaching) {
    for (const inheritor of inheritors.get(current) ?? []) reaching.add(inheritor)
  }
  return reaching
}

/**
 * Drops the role caches, the RBAC projection and the merged view wholesale, since inheritance can reach anyone.
 * `roleIdInput` only narrows the subject sweep; an unusable id sweeps every subject (see {@link invalidateSubject}).
 * SECURITY: an id with half of a surrogate pair also sweeps the holders of its U+FFFD form, which a store that keeps
 * text as UTF-8 deleted or changed in its place, and goes to the peers in both forms.
 */
export function invalidateRoles<TRole extends string>(
  bag: IEngineCacheBag<TRole>,
  roleIdInput: TRole | undefined,
  opts: IInvalidateOptions,
): void {
  let roleId = roleIdInput
  if (roleId !== undefined && (typeof roleId !== 'string' || roleId.length === 0 || roleId.length > 1024)) {
    roleId = undefined
  }
  // Read before the clear below: the sweep needs the inheritance edges the cached closures were built from.
  // `peek`, not `get`: no request asked for this, so it must not move the counters `cacheHitRate` publishes.
  const graph = bag.roleCache.peek('all')
  bag.roleCache.clear()
  bag.rbacPolicyCache.clear()
  bag.inFlight.roles.value = null
  bag.inFlight.merged.value = null
  bag.mergedPolicyCache.clear()
  // SECURITY: unconditional. An in-flight load has no cache entry for the sweep below to match, and one started
  // before a revoke would cache the old roles for a full TTL.
  bag.inFlight.subjects.clear()
  // SECURITY: saving a role an assigned role inherits adds it to closures cached before it existed, and those
  // closures name only the roles that reach it. With no cached graph to name them, every subject goes.
  if (roleId === undefined || graph === undefined) {
    bag.subjectCache.clear()
  } else {
    const affected = rolesReaching(graph, roleId)
    if (LONE_SURROGATE.test(roleId)) for (const id of rolesReaching(graph, asKeptAsUtf8(roleId))) affected.add(id)
    for (const [subjectId, subject] of bag.subjectCache.entries()) {
      const inRoles = subject.roles.some((role) => affected.has(role))
      const inScoped = subject.scopedRoles?.some((sr) => affected.has(sr.role)) ?? false
      if (inRoles || inScoped) bag.subjectCache.delete(subjectId)
    }
  }
  if (opts.broadcast !== false && bag.invalidator) {
    publishQuietly(bag, { kind: 'roles', roleId }, opts.sent)
    if (roleId !== undefined && LONE_SURROGATE.test(roleId)) {
      publishQuietly(bag, { kind: 'roles', roleId: iamAsRoleLiteral<TRole>(asKeptAsUtf8(roleId)) }, opts.sent)
    }
  }
}

/** Per-kind shape check for an inbound event: `subjectId` required, `roleId` optional, neither empty. */
export function isApplicableEvent<TRole extends string>(ev: unknown): ev is IamEngineTypes.IInvalidateEvent<TRole> {
  if (typeof ev !== 'object' || ev === null || Array.isArray(ev)) return false
  const kind = Reflect.get(ev, 'kind')
  if (kind === 'all' || kind === 'policies') return true
  if (kind === 'roles') {
    const roleId = Reflect.get(ev, 'roleId')
    return roleId === undefined || (typeof roleId === 'string' && roleId.length > 0)
  }
  if (kind === 'subject') {
    const subjectId = Reflect.get(ev, 'subjectId')
    return typeof subjectId === 'string' && subjectId.length > 0
  }
  return false
}

/** An inbound value classified once: either an event this engine can apply, or the reason it cannot. */
type IInboundEvent<TRole extends string> =
  | { readonly ok: true; readonly event: IamEngineTypes.IInvalidateEvent<TRole> }
  | { readonly ok: false; readonly reason: string }

/**
 * Classifies an inbound value, reading `kind` and the id it carries once each into an event of the engine's own.
 * Total by construction: the value crossed a transport an operator supplies, so a hostile getter or a revoked proxy has
 * to come back as a reason rather than as a throw into that transport.
 * SECURITY: the value is the sender's, and its fields may be getters. Read once to check it and again to apply it, a
 * `kind` that answered another kind the second time was applied as nothing, though an event that cannot be placed
 * drops every cache.
 */
function classifyInbound<TRole extends string>(ev: unknown): IInboundEvent<TRole> {
  try {
    if (typeof ev !== 'object' || ev === null || Array.isArray(ev)) {
      const got = ev === null ? 'null' : Array.isArray(ev) ? 'array' : typeof ev
      return { ok: false, reason: `not an event object (${got})` }
    }
    const kind: unknown = Reflect.get(ev, 'kind')
    if (kind === 'all' || kind === 'policies') return { event: { kind }, ok: true }
    if (kind === 'roles') {
      const roleId: unknown = Reflect.get(ev, 'roleId')
      if (roleId === undefined) return { event: { kind }, ok: true }
      if (typeof roleId === 'string' && roleId.length > 0) {
        return { event: { kind, roleId: iamAsRoleLiteral<TRole>(roleId) }, ok: true }
      }
      return { ok: false, reason: 'kind "roles" with an unusable id' }
    }
    if (kind === 'subject') {
      const subjectId: unknown = Reflect.get(ev, 'subjectId')
      if (typeof subjectId === 'string' && subjectId.length > 0) return { event: { kind, subjectId }, ok: true }
      return { ok: false, reason: 'kind "subject" with an unusable id' }
    }
    return { ok: false, reason: `unrecognised kind ${senderText(kind)}` }
  } catch (err) {
    return { ok: false, reason: `could not be read (${cutShort(toErrorMessage(err))})` }
  }
}

/** The most characters of a sender's text a reason quotes. */
const SENDER_TEXT_LIMIT = 64

/** `value`, which a sender wrote, as a reason quotes it: as JSON, cut short. */
function senderText(value: unknown): string {
  try {
    return cutShort(String(JSON.stringify(value)))
  } catch {
    return typeof value
  }
}

/** `text`, cut to {@link SENDER_TEXT_LIMIT} characters. */
function cutShort(text: string): string {
  return text.length > SENDER_TEXT_LIMIT ? `${text.slice(0, SENDER_TEXT_LIMIT)}...` : text
}

/** The most distinct reasons reported; see {@link reportUnapplicableEvent}. */
const MAX_INBOUND_REASONS = 64

/** The reasons reported so far, and once there are {@link MAX_INBOUND_REASONS}, the line that says the rest are not. */
const reportedInboundReasons = new Set<string>()

/**
 * Fail closed: something changed that this engine cannot place, so it drops everything rather than guess.
 * Local only, so a peer that sends nonsense cannot amplify it across the fleet. Each reason is reported once, up to
 * {@link MAX_INBOUND_REASONS} of them, and one line then says the rest are not.
 * SECURITY: a reason names the kind the sender wrote, so a set of every reason seen grew for good with each kind a
 * sender made up. The caches are still dropped for each event, reported or not.
 */
function reportUnapplicableEvent(reason: string): void {
  if (reportedInboundReasons.size > MAX_INBOUND_REASONS || reportedInboundReasons.has(reason)) return
  const last = reportedInboundReasons.size === MAX_INBOUND_REASONS
  reportedInboundReasons.add(last ? '' : reason)
  try {
    console.warn(
      last
        ? `[@gentleduck/iam:engine] invalidators delivered events for ${MAX_INBOUND_REASONS} reasons this engine cannot ` +
            'apply. Further reasons are not reported; every local cache is still dropped for each such event.'
        : `[@gentleduck/iam:engine] invalidator delivered an event this engine cannot apply: ${reason}. ` +
            'Every local cache was dropped rather than serve an answer the sender says is stale. ' +
            'Reported once per distinct reason.',
    )
  } catch {}
}

/**
 * Applies an invalidation received from another engine instance, and returns the kind it actually applied, or
 * `undefined` for the event this engine is publishing, which its invalidator handed back; see {@link IOwnPublish}.
 * The value crossed a transport an operator supplies, so it is checked here rather than trusted from its type, and
 * applied as it was read then.
 * NOTE: every branch passes `broadcast: false`; echoing peers' events would grow traffic with the fleet squared.
 */
export function applyInvalidateEvent<TRole extends string>(
  bag: IEngineCacheBag<TRole>,
  event: unknown,
): IamEngineTypes.IInvalidateEvent<TRole>['kind'] | undefined {
  // Cleared already, before it was published.
  if (event !== undefined && event === bag.publishing?.event) return undefined
  const inbound = classifyInbound<TRole>(event)
  if (!inbound.ok) {
    reportUnapplicableEvent(inbound.reason)
    invalidateAll(bag, { broadcast: false })
    return 'all'
  }
  const read = inbound.event
  switch (read.kind) {
    case 'policies':
      invalidatePolicies(bag, { broadcast: false })
      return 'policies'
    case 'roles':
      invalidateRoles(bag, read.roleId, { broadcast: false })
      return 'roles'
    case 'subject':
      invalidateSubject(bag, read.subjectId, { broadcast: false })
      return 'subject'
    default:
      // `all`, and, should a kind be added above without a case here, everything.
      invalidateAll(bag, { broadcast: false })
      return 'all'
  }
}

/** @internal Test seam: the once-per-reason warning is process-wide. */
export function _resetInboundEventReports(): void {
  reportedInboundReasons.clear()
}
