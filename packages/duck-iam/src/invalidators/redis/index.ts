import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { type IamKnownOptions, type IamOptionsProblem, iamReadOptions } from '../../core/config/read-options'
import { iamMarkPublishFailureReported, isApplicableEvent } from '../../core/engine/engine.invalidation'
import type { IamEngineTypes } from '../../core/engine/engine.types'
import { throwIamError } from '../../core/errors'
import { toError } from '../../core/errors/normalize'

/** Redis invalidator integration types. Type-only namespace - zero bundle cost. */
export namespace IamRedisInvalidator {
  /**
   * Minimal pub/sub surface, so no client is a hard dependency. node-redis v4+ fits as it is; ioredis hands messages to
   * `on('message')` and needs a few lines.
   * INFO: back it with two connections - Redis allows no other commands on a subscribed connection.
   */
  export interface IPubSubLike {
    /** Publishes `message` on `channel`. A returned promise's rejection goes to `onPublishError`. */
    publish(channel: string, message: string): unknown
    /**
     * Subscribes `handler` to raw messages on `channel`. A throw or rejection goes to `onSubscribeError`.
     * WARN: on a rejection, remove what this call attached. The invalidator ignores a handler of an earlier attempt, but
     * a listener left behind still costs a parse of every message.
     */
    subscribe(channel: string, handler: (message: string) => void): void | Promise<void>
    /**
     * Detaches `handler`, the one `subscribe` was given, once the invalidator's last engine leaves (e.g. on engine
     * `dispose()`). Optional.
     * SECURITY: remove only `handler`, and send UNSUBSCRIBE only once nothing else on the connection listens to
     * `channel` or is subscribing to it: count a handler from when its SUBSCRIBE is sent, not from its answer, and undo
     * the count if it is refused. Redis keeps one set of channels per connection and applies commands in the order
     * they are sent, so an UNSUBSCRIBE for one invalidator, sent after another's SUBSCRIBE, deafened every other on the
     * same connection, and they still reported themselves subscribed.
     */
    unsubscribe?(channel: string, handler?: (message: string) => void): void | Promise<void>
    /**
     * Whether the connection still hears `channel` right now; `healthCheck()` reports `subscribed: false` while it
     * answers `false` or throws. Optional: without it the invalidator knows only that its own subscribe resolved, not
     * that the connection dropped later.
     */
    isSubscribed?(channel: string): boolean
  }

  /** Configures {@link createIamRedisInvalidator}. */
  export interface IConfig {
    /** Redis pub/sub adapter implementing {@link IPubSubLike}. */
    client: IPubSubLike
    /**
     * Channel name; engines on the same channel share invalidations. Defaults to `'duck-iam:invalidate'`.
     * Prefer {@link tenantId} to building per-tenant names by hand.
     */
    channel?: string
    /**
     * Scopes the channel to `<channel>:tenant:<tenantId>`; must match `/^[A-Za-z0-9_-]{1,64}$/`.
     * SECURITY: set `secret` too - routing alone does not stop a relayed envelope; the signed channel binding does.
     *
     * @example
     * ```ts
     * createIamRedisInvalidator({ client, secret, tenantId: req.tenantSlug })
     * ```
     */
    tenantId?: string
    /**
     * Shared HMAC-SHA256 secret; inbound envelopes that do not verify are dropped.
     * SECURITY: unset (the default), anyone with PUBLISH rights on the channel can wipe caches. Set it in production.
     */
    secret?: string | null
    /**
     * Called when `client.publish` throws or rejects. Local caches are already cleared, but peers miss the event.
     * Without it, a coalesced warning is logged.
     */
    onPublishError?: (err: Error, channel: string) => void
    /**
     * Called when `client.subscribe` fails; `healthCheck()` then reports `subscribed: false` until a retry succeeds.
     * WARN: retries ride on `publish` (at most every 5s), so a node that never writes never recovers.
     */
    onSubscribeError?: (err: Error, channel: string) => void
    /**
     * Replaces the drop warning, coalesced per invalidator per reason per 60s: the first drop of a reason is reported
     * at once, and those that follow within 60s in one call when the window closes. Each call stands for one drop plus
     * `suppressed` it held back, so `1 + suppressed` summed over the calls counts every drop.
     * Also receives publish failures when `onPublishError` is unset. A hook that throws, or whose promise rejects, is
     * ignored, the rejection logged with `console.error`; so are those of `onPublishError` and `onSubscribeError`.
     * SECURITY: `reason` never carries inbound message content, and coalescing stops inbound traffic flooding the hook.
     */
    onMessageDropped?: (reason: string, channel: string, suppressed: number) => void
    /**
     * Accepts pre-v2 envelopes, whose signature does not cover the channel, during a rolling upgrade.
     * SECURITY: while on, an envelope signed for any channel sharing this secret verifies here; warns at construction.
     */
    acceptLegacyUnboundEnvelopes?: boolean
  }
}

const DEFAULT_CHANNEL = 'duck-iam:invalidate'

/** Every option {@link createIamRedisInvalidator} reads; any other key is refused. */
const INVALIDATOR_OPTIONS: IamKnownOptions<IamRedisInvalidator.IConfig> = {
  acceptLegacyUnboundEnvelopes: true,
  channel: true,
  client: true,
  onMessageDropped: true,
  onPublishError: true,
  onSubscribeError: true,
  secret: true,
  tenantId: true,
}

/** Throws for options `iamReadOptions` refuses: no object, or a key the invalidator does not know. */
function refuseInvalidatorOptions(problem: IamOptionsProblem): never {
  if (problem.reason === 'not-an-object') {
    return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
      constraint: 'an object of createIamRedisInvalidator options',
      field: 'config',
      got: problem.got,
    })
  }
  return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
    constraint: 'an option of createIamRedisInvalidator',
    field: problem.key,
    got: 'unknown option',
    ...(problem.nearest !== undefined && { nearest: problem.nearest }),
  })
}

/** How a refusal names a value of the wrong type. */
function typeOfValue(value: unknown): string {
  if (value === null) return 'null'
  if (Array.isArray(value)) return 'an array'
  if (value === '') return 'an empty string'
  const type = typeof value
  return type === 'object' || type === 'undefined' ? `an ${type}` : `a ${type}`
}

/**
 * The options as {@link createIamRedisInvalidator} uses them, each read once, and each refused when it is of a type it
 * cannot use. `undefined` is an option left out.
 * SECURITY: a key it does not know was ignored, and a value of the wrong type was taken. A node given `tenantID`,
 * `chanel` or `tenantId: null` moved to a channel where it heard no peer's revoke, one given a number for `secret`
 * published nothing, and a hook that is no function swallowed the warning it replaced. healthCheck said ok on each.
 */
function readInvalidatorOptions(input: unknown): IamRedisInvalidator.IConfig {
  const config = iamReadOptions<IamRedisInvalidator.IConfig>(input, INVALIDATOR_OPTIONS, refuseInvalidatorOptions)
  const { channel, secret, tenantId } = config
  if (channel !== undefined && (typeof channel !== 'string' || channel.length === 0)) {
    throwIamError('IAM_ENGINE_INVALID_CONFIG', {
      constraint: 'a non-empty string',
      field: 'channel',
      got: typeOfValue(channel),
    })
  }
  if (tenantId !== undefined && typeof tenantId !== 'string') {
    throwIamError('IAM_REDIS_INVALIDATOR_TENANT_ID_INVALID', { got: typeOfValue(tenantId) })
  }
  if (secret !== undefined && secret !== null && typeof secret !== 'string') {
    throwIamError('IAM_ENGINE_INVALID_CONFIG', {
      constraint: 'a non-empty string, or null to accept unsigned messages',
      field: 'secret',
      got: typeOfValue(secret),
    })
  }
  for (const hook of ['onMessageDropped', 'onPublishError', 'onSubscribeError'] as const) {
    const value: unknown = config[hook]
    if (value !== undefined && typeof value !== 'function') {
      throwIamError('IAM_ENGINE_INVALID_CONFIG', { constraint: 'a function', field: hook, got: typeOfValue(value) })
    }
  }
  return config
}

/** Whether `value` has a callable `then`, i.e. can still reject later; client return types vary. */
function isThenable(value: unknown): value is PromiseLike<unknown> {
  if (value === null || (typeof value !== 'object' && typeof value !== 'function')) return false
  return typeof Reflect.get(value, 'then') === 'function'
}

/**
 * Calls an optional operator hook, swallowing any throw so a broken hook cannot break the fail-soft contract.
 * SECURITY: a hook's type says `void`, which an async function is too, and an arrow that returns a pager client's
 * promise is one. Its rejection is logged with `console.error` and otherwise ignored. Up to 6.0.0 it was left
 * unhandled, which ends the process on Node and Deno.
 * @returns Whether `hook` was present (called or not), so the caller can fall back only when there was none.
 */
function tryHook<TArgs extends unknown[]>(
  name: 'onMessageDropped' | 'onPublishError' | 'onSubscribeError',
  hook: ((...args: TArgs) => void) | undefined,
  ...args: TArgs
): boolean {
  if (!hook) return false
  try {
    const returned: unknown = hook(...args)
    settleHookQuietly(name, returned)
  } catch {
    /* operator hook itself threw - preserve fail-soft contract */
  }
  return true
}

/** Handles the rejection of what a hook returned when it is a thenable, by logging it; reading `then` can throw too. */
function settleHookQuietly(name: string, returned: unknown): void {
  if ((typeof returned !== 'object' && typeof returned !== 'function') || returned === null) return
  const then: unknown = Reflect.get(returned, 'then')
  if (typeof then !== 'function') return
  then.call(returned, undefined, (reason: unknown) => {
    try {
      console.error(`[@gentleduck/iam:invalidator:redis] ${name} rejected:`, reason)
    } catch {
      // Nowhere left to say it, such as a closed stdout.
    }
  })
}

/** Replay window in ms. Signed envelopes whose `ts` is further than this from now, either way, are dropped. */
const REPLAY_WINDOW_MS = 30_000

/** Cap on remembered signatures, so a flood costs bounded memory rather than unbounded. */
const MAX_SEEN_SIGNATURES = 5_000

/** Signatures already applied on this channel, so a verbatim envelope is not replayed inside the window. */
interface ISeenEnvelopes {
  /**
   * `false` when this signature was already accepted; recording it otherwise, for as long as its envelope can pass the
   * window. `ts` is the envelope's signed timestamp and `now` the time the window was checked at.
   * SECURITY: pass the signature as this node computed it, never as received. Hex reads `A-F` as `a-f`, so one signature
   * can arrive spelled many ways, and keyed by the received text each spelling was a new entry.
   */
  accept(sig: string, ts: number, now: number): boolean
}

/**
 * Keeps each signature until `max(now, ts) + REPLAY_WINDOW_MS`, the last moment its envelope passes the window.
 * SECURITY: the window is checked against `ts`, not against arrival. Kept for 30s after it arrived, as up to 6.0.0, an
 * envelope from a node whose clock ran ahead was still inside its window when its entry went, and a copy sent then was
 * applied again. `now` must be the time the window was checked at, so the two cannot disagree by a tick.
 * NOTE: entries go in by arrival but expire by `ts`, so the prune stops at the first one still kept, and an expired one
 * behind it stays until then. Its envelope cannot reach `accept` meanwhile: the window already drops it. An entry from
 * a clock running ahead stays longer than 30s from arrival, so such a clock fills `MAX_SEEN_SIGNATURES` a little
 * sooner.
 */
function createSeenEnvelopes(): ISeenEnvelopes {
  const seen = new Map<string, number>()
  return {
    accept(sig, ts, now) {
      for (const [seenSig, keptUntil] of seen) {
        if (now <= keptUntil) break
        seen.delete(seenSig)
      }
      if (seen.has(sig)) return false
      seen.set(sig, Math.max(now, ts) + REPLAY_WINDOW_MS)
      // Oldest first, by arrival; the prune above usually gets there first. A copy of the one pushed out that is still
      // inside its window is then applied again: one more cache clear, never an allow. Refusing the new envelope
      // instead would leave a cache stale.
      while (seen.size > MAX_SEEN_SIGNATURES) {
        const oldest = seen.keys().next()
        if (oldest.done) break
        seen.delete(oldest.value)
      }
      return true
    },
  }
}

/**
 * Wire-format version. Bump when the envelope shape changes incompatibly.
 * SECURITY: v2 signs the channel, so an envelope signed for one channel does not verify on another sharing the secret.
 */
const ENVELOPE_V = 2

/** The pre-v2 wire version, accepted only under `acceptLegacyUnboundEnvelopes`. */
const ENVELOPE_V_UNBOUND = 1

/** Channels already reported as accepting pre-v2, channel-unbound envelopes. */
const _UNBOUND_WARNED = new Set<string>()

/**
 * Channels already warned about running unsigned.
 * NOTE: keyed per channel so each tenant's invalidator warns once; a process-wide latch would hide all but the first.
 */
const _UNSIGNED_WARNED = new Set<string>()

/** Channels already warned about not subscribing on Cloudflare Workers. */
const _WORKERS_WARNED = new Set<string>()

/**
 * Whether this runs on Cloudflare Workers: `navigator.userAgent` says so from compat date 2024-09-23, and workerd has
 * `WebSocketPair` at every compat date.
 */
function onCloudflareWorkers(): boolean {
  const nav: unknown = Reflect.get(globalThis, 'navigator')
  if (typeof nav === 'object' && nav !== null && Reflect.get(nav, 'userAgent') === 'Cloudflare-Workers') return true
  return typeof Reflect.get(globalThis, 'WebSocketPair') === 'function'
}

/** Emits `message` once per `channel`, tracked in `warned`; a no-op on every later call for the same channel. */
function warnOncePerChannel(warned: Set<string>, channel: string, message: string): void {
  if (warned.has(channel)) return
  warned.add(channel)
  console.warn(message)
}

/** Minimum gap between drop warns of one reason from one invalidator. */
const DROP_WARN_WINDOW_MS = 60_000
/** The most reasons of one kind given a window of their own; the rest share one. */
const MAX_DROP_REASONS = 32
/** The key of the window the reasons past {@link MAX_DROP_REASONS} share; no reason is spelled so. */
const OTHER_DROP_REASONS = '\u0000other'

/** One reason's coalescing window: when it opened, the drops held back since, and the timer that reports them. */
interface IDropWindow {
  readonly opened: number
  held: number
  /** The reason of the last drop held back, which is the window's own unless it is the shared one. */
  lastReason: string
  timer: ReturnType<typeof setTimeout> | undefined
}
/**
 * Minimum gap between `subscribe` retries after a failure.
 * NOTE: retries ride on `publish`, so without a floor an outage during a write burst issues one subscribe per write.
 */
const RESUBSCRIBE_MIN_INTERVAL_MS = 5_000

/**
 * Log-safe channel name: the tenant segment becomes a truncated, unsalted SHA-256, so it still matches across hosts.
 * SECURITY: drop warnings are attacker-triggerable, so logs must not name tenants. Not a confidentiality boundary.
 */
function redactChannel(channelName: string): string {
  const marker = ':tenant:'
  const at = channelName.lastIndexOf(marker)
  if (at === -1) return channelName
  const tenantId = channelName.slice(at + marker.length)
  const digest = createHash('sha256').update(tenantId).digest('hex').slice(0, 8)
  return `${channelName.slice(0, at)}${marker}${digest}`
}

/** SECURITY: pre-auth limits on inbound messages, checked before the HMAC, so keep them cheap and stack-safe. */
const MAX_WIRE_BYTES = 16 * 1024
const MAX_PAYLOAD_DEPTH = 8
const MAX_PAYLOAD_KEYS = 64
/** Recursion cap on {@link canonicalJSON} itself, for callers without the wire guard in front. */
const CANONICAL_MAX_DEPTH = 16

/**
 * Nesting depth and total key count of a parsed JSON value, or `null` once either cap is exceeded.
 * SECURITY: iterative, so hostile nesting cannot overflow the stack.
 */
function _measurePayload(root: unknown): { depth: number; keys: number } | null {
  if (root === null || typeof root !== 'object') return { depth: 0, keys: 0 }
  // Stack entries: [node, depth]. Depth of root container itself is 1.
  const stack: Array<[unknown, number]> = [[root, 1]]
  let maxDepth = 0
  let totalKeys = 0
  while (stack.length > 0) {
    const top = stack.pop()
    if (!top) break
    const [node, depth] = top
    if (depth > maxDepth) maxDepth = depth
    if (depth > MAX_PAYLOAD_DEPTH) return null
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        const child = node[i]
        if (child !== null && typeof child === 'object') stack.push([child, depth + 1])
      }
    } else if (node !== null && typeof node === 'object') {
      const keys = Object.keys(node)
      totalKeys += keys.length
      if (totalKeys > MAX_PAYLOAD_KEYS) return null
      for (const key of keys) {
        const child: unknown = Reflect.get(node, key)
        if (child !== null && typeof child === 'object') stack.push([child, depth + 1])
      }
    }
  }
  return { depth: maxDepth, keys: totalKeys }
}

/**
 * JSON with sorted object keys, so publisher and verifier hash the same bytes whatever the key order.
 * Depth-capped for the publish path, which has no wire guard in front of it.
 */
function canonicalJSON(v: unknown, _depth = 0): string {
  if (_depth > CANONICAL_MAX_DEPTH) throwIamError('IAM_REDIS_INVALIDATOR_CANONICAL_DEPTH_EXCEEDED', { depth: _depth })
  if (v === null || typeof v !== 'object') return JSON.stringify(v)
  if (Array.isArray(v)) return `[${v.map((x) => canonicalJSON(x, _depth + 1)).join(',')}]`
  const keys = Object.keys(v).sort()
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJSON(Reflect.get(v, k), _depth + 1)}`).join(',')}}`
}

/**
 * HMAC pre-image for publishing: canonical JSON of the value after a JSON round-trip, which is what the receiver sees.
 * NOTE: without the round-trip, JSON-lossy values such as `roleId: undefined` hash differently and never verify.
 */
function signingPreimage(value: unknown): string {
  return canonicalJSON(JSON.parse(JSON.stringify(value)))
}

/** Signed wire envelope `{ v, sig, payload }`; unsigned mode sends `{ instanceId, event }` instead. */
interface SignedEnvelope<TRole extends string> {
  readonly v: 2
  readonly sig: string
  readonly payload: {
    readonly channel: string
    readonly instanceId: string
    readonly event: IamEngineTypes.IInvalidateEvent<TRole>
    /**
     * Random hex, new for every publish, so no two publishes share a signature.
     * NOTE: never read on receive, so an envelope from a 6.0.0 node, which has none, still verifies.
     */
    readonly nonce: string
    readonly ts: number
  }
}

/** Bytes of randomness in each envelope's nonce. */
const NONCE_BYTES = 16

/**
 * A signature as it may arrive: an HMAC-SHA256 in hex, either case. Upper case still verifies, as on 6.0.0.
 * SECURITY: checked before `safeHexEqual`, which does not check it. `Buffer.from(s, 'hex')` reads a character above
 * U+00FF by its low byte, so U+0161 reads as `a` and about 248 characters read as each digit.
 */
const SIGNATURE_SHAPE = /^[0-9a-f]{64}$/i

/**
 * Compares two hex strings; `false` on any type, length or decode mismatch.
 * SECURITY: constant-time via `timingSafeEqual`, never `===`. Lengths go first because it throws on a mismatch.
 * NOTE: a string that only reads as hex, such as one with U+0161 for `a`, decodes to the same bytes and compares equal;
 * the caller refuses it first, with `SIGNATURE_SHAPE`.
 */
function safeHexEqual(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') return false
  if (a.length !== b.length) return false
  let ab: Buffer
  let bb: Buffer
  try {
    ab = Buffer.from(a, 'hex')
    bb = Buffer.from(b, 'hex')
  } catch {
    return false
  }
  // SECURITY: `ab.length === 0` is unreachable today (the caller's `b` is a full HMAC) but stops two empty
  // buffers comparing equal.
  if (ab.length !== bb.length || ab.length === 0) return false
  return timingSafeEqual(ab, bb)
}

/**
 * Cross-instance cache invalidation over Redis pub/sub. Delivery is at-least-once while the subscriber is connected,
 * and invalidation is idempotent.
 * WARN: Redis keeps no message for a subscriber that is away, so one published while this node reconnects never
 * arrives. Clear the caches when the subscriber connection is ready again (ioredis and node-redis emit `ready`), as
 * the invalidator page shows, or a revoke made meanwhile is honored here until `cacheTTL` ends.
 * SECURITY: set `secret` in production; signed envelopes are held to a 30s replay window, and each is applied once
 * while this node remembers its signature, at most 5,000 at a time. Past that the oldest goes, and a copy of it still
 * inside its window is applied again, which only clears the caches once more.
 *
 * @template TRole - Role identifier union the engine is parameterised over.
 * @param options - Supplies the client and optional channel; see {@link IamRedisInvalidator.IConfig}. Each option is
 * read once, a getter a class defines included.
 * @returns An {@link IamEngineTypes.IInvalidator} bound to the configured channel.
 * @throws `IAM_ENGINE_INVALID_CONFIG` for options that are no object, a key that is no option (with `nearest`), a
 * `channel` that is no non-empty string, a `secret` that is no string or `null`, or a hook that is no function.
 * `IAM_REDIS_INVALIDATOR_TENANT_ID_INVALID` for a `tenantId` that is no slug, `null` included, and
 * `IAM_REDIS_INVALIDATOR_SECRET_EMPTY` for an empty `secret`.
 * @example
 * ```ts
 * import { createIamRedisInvalidator } from '@gentleduck/iam/invalidators/redis'
 *
 * const engine = new IamEngine({
 *   adapter,
 *   invalidator: createIamRedisInvalidator({
 *     client: redisPubSub,
 *     secret: process.env.IAM_INVALIDATE_SECRET,
 *   }),
 * })
 * ```
 */
export function createIamRedisInvalidator<TRole extends string = string>(
  options: IamRedisInvalidator.IConfig,
): IamEngineTypes.IInvalidator<TRole> {
  const config = readInvalidatorOptions(options)
  const baseChannel = config.channel ?? DEFAULT_CHANNEL
  // SECURITY: shape-check the tenant slug so it cannot inject pub/sub wildcards.
  let channel = baseChannel
  if (config.tenantId !== undefined) {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(config.tenantId)) {
      throwIamError('IAM_REDIS_INVALIDATOR_TENANT_ID_INVALID', { got: config.tenantId })
    }
    channel = `${baseChannel}:tenant:${config.tenantId}`
  }
  /**
   * This invalidator's id on the bus, drawn the first time a message goes out or comes in.
   * SECURITY: Cloudflare Workers refuses to draw a random value while a Worker's top level runs, so drawn when the
   * invalidator was built, as up to 6.0.0, it kept a Worker that built one there from starting.
   */
  let instanceId: string | undefined
  const ownId = (): string => {
    if (instanceId === undefined) instanceId = generateInstanceId()
    return instanceId
  }
  const handlers = new Set<(event: IamEngineTypes.IInvalidateEvent<TRole>) => void>()
  /**
   * Hands `event` to every engine subscribed here, each on its own, so one that throws cannot cost another a revoke.
   * NOTE: this is also how engines that share this invalidator hear each other, since the bus echo is dropped.
   */
  const deliver = (event: IamEngineTypes.IInvalidateEvent<TRole>): void => {
    for (const h of handlers) {
      try {
        h(event)
      } catch (err) {
        console.error('[@gentleduck/iam:invalidator:redis] invalidation handler threw - continuing', err)
      }
    }
  }
  // SECURITY: refuse an empty key rather than sign with it. `createHmac('sha256', '')` is legal, so the documented
  // `secret: process.env.IAM_INVALIDATE_SECRET` wiring would run "signed" with a key anyone can guess whenever the
  // variable is set but empty - and the unsigned-channel warning would stay silent because a secret was present.
  if (config.secret !== undefined && config.secret !== null && config.secret.length === 0) {
    throwIamError('IAM_REDIS_INVALIDATOR_SECRET_EMPTY')
  }
  const secret = config.secret ?? null
  const acceptLegacyUnbound = config.acceptLegacyUnboundEnvelopes === true

  if (acceptLegacyUnbound && secret !== null) {
    warnOncePerChannel(
      _UNBOUND_WARNED,
      channel,
      `[@gentleduck/iam:invalidator:redis] \`acceptLegacyUnboundEnvelopes\` is on for channel ${JSON.stringify(redactChannel(channel))} - pre-v2 envelopes are accepted, and their signature does not cover the channel. Any party holding this secret for any channel can forge messages here. Turn it off once every node publishes v:${ENVELOPE_V}.`,
    )
  }

  if (secret === null) {
    warnOncePerChannel(
      _UNSIGNED_WARNED,
      channel,
      `[@gentleduck/iam:invalidator:redis] \`secret\` not set on channel ${JSON.stringify(redactChannel(channel))} - accepting unsigned pub/sub. Anyone with PUBLISH rights on the channel can wipe caches. Pass \`secret\` to require HMAC-SHA256.`,
    )
  }

  /**
   * Drop-warn coalescing windows, per kind and then per reason.
   * SECURITY: per invalidator. At module scope, keyed by channel, the first of two invalidators on one channel to drop
   * a message used up the window, and the other's `onMessageDropped` heard nothing for 60s.
   */
  const dropWindows = new Map<'inbound' | 'publish', Map<string, IDropWindow>>()

  /** Hands one report to `onMessageDropped`, or else to the console. */
  function emitDrop(channelName: string, reason: string, suppressed: number, tail: string): void {
    if (tryHook('onMessageDropped', config.onMessageDropped, reason, channelName, suppressed)) return
    console.warn(
      `[@gentleduck/iam:invalidator:redis] dropping unverifiable message on channel ${JSON.stringify(redactChannel(channelName))} (${reason}). ${tail}`,
    )
  }

  /**
   * Reports an inbound drop or publish failure: the first of each reason at once, and those that follow within
   * {@link DROP_WARN_WINDOW_MS} as one report when the window closes. Each report stands for one drop plus the
   * `suppressed` it held back, so `1 + suppressed` summed over the reports counts every drop.
   * SECURITY: each kind, and each reason within it, has its own window. With one window per kind, junk on the channel
   * counted a dropped revoke under its own reason, so a half-done secret rotation or a clock out of step went unnamed,
   * and the count a window held was lost when no drop came after it. The reasons are a fixed set, but a publish failure
   * quotes the client's error, so past {@link MAX_DROP_REASONS} of one kind the rest share one window.
   * NOTE: the window's count is reported from a timer, and by the next drop after the window where no timer runs.
   */
  function reportDrop(kind: 'inbound' | 'publish', channelName: string, reason: string): void {
    const now = Date.now()
    let windows = dropWindows.get(kind)
    if (windows === undefined) {
      windows = new Map()
      dropWindows.set(kind, windows)
    }
    if (!windows.has(reason) && windows.size >= MAX_DROP_REASONS) forgetClosedDropWindows(windows, now)
    const key = windows.has(reason) || windows.size < MAX_DROP_REASONS ? reason : OTHER_DROP_REASONS
    const open = windows.get(key)
    if (open !== undefined && now - open.opened < DROP_WARN_WINDOW_MS) {
      open.held++
      open.lastReason = reason
      if (open.timer === undefined) open.timer = closeDropWindowLater(windows, key, open, channelName, now)
      return
    }
    // No window, or one whose timer never ran: this drop opens the next, carrying what that one held back.
    const held = open?.held ?? 0
    if (open?.timer !== undefined) clearTimeout(open.timer)
    windows.set(key, { held: 0, lastReason: reason, opened: now, timer: undefined })
    emitDrop(
      channelName,
      reason,
      held,
      held > 0
        ? `${held} prior drops coalesced. Further drops for this reason within ${DROP_WARN_WINDOW_MS}ms are coalesced.`
        : `Further drops for this reason within ${DROP_WARN_WINDOW_MS}ms are coalesced.`,
    )
  }

  /** Drops the windows that have closed with nothing held back, so a reason seen once long ago frees its place. */
  function forgetClosedDropWindows(windows: Map<string, IDropWindow>, now: number): void {
    for (const [key, open] of windows) {
      if (open.held === 0 && now - open.opened >= DROP_WARN_WINDOW_MS) windows.delete(key)
    }
  }

  /** Schedules the report of what `open` held back for when it closes, without keeping the process up for it. */
  function closeDropWindowLater(
    windows: Map<string, IDropWindow>,
    key: string,
    open: IDropWindow,
    channelName: string,
    now: number,
  ): ReturnType<typeof setTimeout> {
    const timer: ReturnType<typeof setTimeout> = setTimeout(
      () => {
        if (windows.get(key) !== open) return
        windows.delete(key)
        // One report for the last drop held back, plus the others.
        emitDrop(
          channelName,
          open.lastReason,
          open.held - 1,
          `${open.held} further drops for this reason were coalesced in the last ${DROP_WARN_WINDOW_MS}ms.`,
        )
      },
      Math.max(0, open.opened + DROP_WARN_WINDOW_MS - now),
    )
    const handle: unknown = timer
    if (typeof handle === 'object' && handle !== null) (handle as { unref?: () => void }).unref?.()
    return timer
  }

  /** Inbound-drop reporter handed to {@link parseIncoming}. */
  const warnDropOnce = (channelName: string, reason: string): void => reportDrop('inbound', channelName, reason)

  // Only signed envelopes carry a signature to remember; without a secret nothing here is authentic anyway.
  const seenEnvelopes = secret === null ? null : createSeenEnvelopes()

  function reportSubscribeFailure(err: unknown): void {
    const error = toError(err)
    if (!tryHook('onSubscribeError', config.onSubscribeError, error, channel)) {
      console.warn(
        `[@gentleduck/iam:invalidator:redis] subscribe to ${JSON.stringify(redactChannel(channel))} failed (${error.message}) - this node receives no invalidations and serves stale allow decisions until a retry succeeds. A retry is attempted from publish() (at most once every ${RESUBSCRIBE_MIN_INTERVAL_MS}ms) and from any further subscribe(); an engine calls subscribe() once at setup and never again, so a node that never writes never retries. engine.healthCheck() reports \`invalidator: { subscribed: false }\` meanwhile. Pass \`onSubscribeError\` to handle this.`,
      )
    }
  }

  /**
   * SECURITY: on Cloudflare Workers no subscription outlives the request that opened it, so a subscription there is
   * deaf from the next request on, and up to 6.0.0 the invalidator still reported itself subscribed. It does not
   * subscribe there, reports `subscribed: false`, and still publishes.
   */
  const onWorkers = onCloudflareWorkers()

  /**
   * Removes `handler` from the client, reporting a failure; see {@link IamRedisInvalidator.IPubSubLike.unsubscribe}.
   * @returns A promise that settles, and never rejects, once the client has answered, when it answers later.
   */
  const release = (handler: (message: string) => void): Promise<void> | undefined => {
    // Catch an async rejection, as in `publish`. A failed teardown only warns; there is no hook for it.
    let unsubscribed: unknown
    try {
      unsubscribed = config.client.unsubscribe?.(channel, handler)
    } catch (err) {
      unsubscribed = Promise.reject(err)
    }
    if (!isThenable(unsubscribed)) return undefined
    return Promise.resolve(unsubscribed).then(
      () => undefined,
      (err: unknown) => {
        console.warn(
          `[@gentleduck/iam:invalidator:redis] unsubscribe from ${JSON.stringify(redactChannel(channel))} failed`,
          err,
        )
      },
    )
  }

  // NOTE: `subscribed` latches only once `subscribe()` resolves, so a failed attempt stays retryable.
  // A publish-driven (`opportunistic`) retry is floored and never initiates: a subscribed client cannot publish.
  let subscribed = false
  let subscribing = false
  let lastAttemptAt = 0
  /**
   * Bumped by every attempt and every teardown. A subscribe still in flight cannot latch state onto a torn-down
   * subscription, and a handler of an earlier attempt goes quiet.
   * SECURITY: a wrapper that kept the listener of a refused attempt, or of a torn-down subscription, made every
   * envelope reach the engines twice after a retry, and the copy was reported as a replayed envelope.
   */
  let subscribeGen = 0
  /** The handler of the current attempt, which the teardown releases. */
  let current: ((message: string) => void) | undefined
  /** The current attempt, settled once its subscribe is answered and, when it was torn down meanwhile, released. */
  let attempt: Promise<void> | undefined
  /**
   * An attempt torn down while its subscribe was in flight, which the next attempt waits for.
   * SECURITY: what such a subscribe added is released once it is answered. The next engine's SUBSCRIBE, sent at once,
   * went out before that UNSUBSCRIBE, so Redis applied them in that order and the connection heard nothing, while
   * this invalidator said it was subscribed. Every revoke after was missed until another SUBSCRIBE on the connection.
   */
  let releasing: Promise<void> | undefined
  /** The handlers of attempts whose subscribe waits for {@link releasing} and has not been sent. */
  const waiting = new WeakSet<(message: string) => void>()
  const ensureSubscribed = (opportunistic: boolean) => {
    if (onWorkers) {
      warnOncePerChannel(
        _WORKERS_WARNED,
        channel,
        `[@gentleduck/iam:invalidator:redis] on Cloudflare Workers no subscription outlives the request that opened it, so this invalidator does not subscribe to ${JSON.stringify(redactChannel(channel))}, and engine.healthCheck() reports \`invalidator: { subscribed: false }\`. It still publishes, so a Node fleet on the channel hears this Worker's writes. Keep \`cacheTTL\` short here, so a revoke made elsewhere reaches every isolate within it.`,
      )
      return
    }
    if (subscribed || subscribing) return
    const now = Date.now()
    if (opportunistic) {
      if (lastAttemptAt === 0) return
      if (now - lastAttemptAt < RESUBSCRIBE_MIN_INTERVAL_MS) return
    }
    lastAttemptAt = now
    subscribing = true
    const gen = ++subscribeGen
    const handler = (message: string): void => {
      if (gen !== subscribeGen) return
      const parsed = parseIncoming<TRole>(message, secret, channel, warnDropOnce, acceptLegacyUnbound, seenEnvelopes)
      // NOTE: skip our own messages by instance id; `publish` already handed them to every engine here.
      if (!parsed || parsed.instanceId === ownId()) return
      deliver(parsed.event)
    }
    current = handler
    const before = releasing
    let asked = before === undefined
    let sent: Promise<unknown>
    if (before === undefined) {
      try {
        sent = Promise.resolve(config.client.subscribe(channel, handler))
      } catch (err) {
        // A client that throws synchronously never produces a promise.
        subscribing = false
        reportSubscribeFailure(err)
        return
      }
    } else {
      waiting.add(handler)
      sent = before.then(() => {
        waiting.delete(handler)
        // Torn down again before the release it waits for: nothing to send.
        if (gen !== subscribeGen) return undefined
        asked = true
        return config.client.subscribe(channel, handler)
      })
    }
    attempt = sent
      .then((): Promise<void> | undefined => {
        if (gen === subscribeGen) {
          subscribed = true
          return undefined
        }
        // Torn down while it was in flight: release what landed late, or the connection keeps it.
        return asked && current !== handler ? release(handler) : undefined
      })
      .catch(reportSubscribeFailure)
      .finally(() => {
        if (gen === subscribeGen) subscribing = false
      })
  }

  /** Whether this node hears the channel now: its own subscribe resolved, and the client, when it can say, agrees. */
  const hearing = (): boolean => {
    if (onWorkers || !subscribed) return false
    const ask = config.client.isSubscribed
    if (ask === undefined) return true
    try {
      return ask.call(config.client, channel) === true
    } catch {
      return false
    }
  }

  return {
    publish(event) {
      // SECURITY: first, and whatever the bus does. Engines that share this invalidator hear each other only here, so
      // without it a role revoked through one stayed granted in the others until their caches expired. The engine that
      // published is handed it too, and passes over the event it is publishing, as it cleared its caches before.
      deliver(event)
      let payload: string
      if (secret !== null) {
        // SECURITY: sign the channel too; on a shared secret a signature alone only proves "some tenant". The nonce
        // keeps the same event published twice in one millisecond from signing alike: peers refuse a signature they
        // have seen, and would drop the second write's invalidation as a replay.
        const nonce = randomBytes(NONCE_BYTES).toString('hex')
        const inner = { channel, event, instanceId: ownId(), nonce, ts: Date.now() }
        const sig = createHmac('sha256', secret).update(signingPreimage(inner)).digest('hex')
        const envelope: SignedEnvelope<TRole> = { payload: inner, sig, v: ENVELOPE_V }
        payload = JSON.stringify(envelope)
      } else {
        payload = JSON.stringify({ event, instanceId: ownId() })
      }
      // Non-fatal, but reported so a long outage does not desync nodes unnoticed.
      // SECURITY: and rejected, so a transaction's `flush()` keeps the event for a retry. The rejection is handled
      // here as well, so a caller that drops the promise does not end Node under `--unhandled-rejections=throw`.
      const publishFailed = (err: unknown): Promise<void> => {
        const error = toError(err)
        if (!tryHook('onPublishError', config.onPublishError, error, channel)) {
          // Separate budget from inbound drops; see `reportDrop`.
          reportDrop('publish', channel, `publish failed (${error.message})`)
        }
        const failed = Promise.reject(iamMarkPublishFailureReported(error))
        failed.then(undefined, () => {})
        return failed
      }
      // Retry a failed subscribe here; a no-op unless one was already attempted and failed.
      ensureSubscribed(true)
      try {
        const result = config.client.publish(channel, payload)
        // NOTE: ioredis rejects rather than throws; left unhandled, that crashes Node under
        // `--unhandled-rejections=throw`.
        if (!isThenable(result)) return undefined
        const sent = Promise.resolve(result).then(() => undefined, publishFailed)
        sent.then(undefined, () => {})
        return sent
      } catch (err) {
        return publishFailed(err)
      }
    },
    status() {
      return { subscribed: hearing() }
    },
    subscribe(handler) {
      ensureSubscribed(false)
      handlers.add(handler)
      return () => {
        handlers.delete(handler)
        if (handlers.size === 0 && !onWorkers) {
          subscribed = false
          // The next attempt waits for this one's late release; see `releasing`.
          if (subscribing && attempt !== undefined) {
            const settled = attempt
            releasing = settled
            void settled.then(() => {
              if (releasing === settled) releasing = undefined
            })
          }
          // A subscribe still in flight would otherwise latch `subscribed` back on and leave `subscribing` set,
          // so the next `subscribe()` returns early and never re-registers with the client.
          subscribing = false
          subscribeGen++
          const leaving = current
          current = undefined
          // A subscribe still waiting for an earlier release is never sent, so it has nothing to release.
          if (leaving !== undefined && !waiting.has(leaving)) release(leaving)
        }
      }
    },
  }
}

/**
 * Decodes and verifies an inbound message into `{ instanceId, event }`, or reports the drop and returns `null`.
 * SECURITY: a secret admits only verified, in-window envelopes; no secret admits only the unsigned legacy shape.
 */
function parseIncoming<TRole extends string>(
  s: string,
  secret: string | null,
  channel: string,
  warnDropOnce: (channel: string, reason: string) => void,
  acceptLegacyUnbound: boolean,
  seenEnvelopes: ISeenEnvelopes | null,
): { instanceId: string; event: IamEngineTypes.IInvalidateEvent<TRole> } | null {
  if (typeof s !== 'string') return null
  // SECURITY: pre-auth size cap in UTF-8 bytes; `s.length` undercounts multi-byte text.
  if (Buffer.byteLength(s, 'utf8') > MAX_WIRE_BYTES) {
    warnDropOnce(channel, 'oversize wire message')
    return null
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(s)
  } catch {
    if (secret !== null) warnDropOnce(channel, 'invalid JSON')
    return null
  }
  if (typeof parsed !== 'object' || parsed === null) return null
  // Depth/key cap, so `canonicalJSON` below is safe on hostile input.
  if (_measurePayload(parsed) === null) {
    warnDropOnce(channel, 'payload exceeds depth/key limits')
    return null
  }

  const wireVersion = Reflect.get(parsed, 'v')
  const isUnbound = wireVersion === ENVELOPE_V_UNBOUND

  // Signed envelope path.
  if (wireVersion === ENVELOPE_V || isUnbound) {
    // SECURITY: unverifiable without a secret, and a forged `instanceId` would suppress real events.
    // Checked before the version so the reason names the misconfiguration.
    if (secret === null) {
      warnDropOnce(channel, `v:${String(wireVersion)} envelope received without secret configured`)
      return null
    }
    if (isUnbound && !acceptLegacyUnbound) {
      // Correctly signed, but the signature does not name its channel.
      warnDropOnce(channel, `v:${ENVELOPE_V_UNBOUND} envelope is not channel-bound`)
      return null
    }
    const sig = Reflect.get(parsed, 'sig')
    const payload = Reflect.get(parsed, 'payload')
    if (typeof sig !== 'string' || typeof payload !== 'object' || payload === null) {
      warnDropOnce(channel, 'malformed envelope')
      return null
    }
    // SECURITY: refused before the HMAC, as every other wrong signature is. Up to 6.0.0 a `sig` spelled with characters
    // that only read as hex digits verified, and the replay check took each spelling for a new signature.
    if (!SIGNATURE_SHAPE.test(sig)) {
      warnDropOnce(channel, 'signature mismatch')
      return null
    }
    // SECURITY: `payload` is already round-tripped, matching `signingPreimage`; compared in constant time.
    const expected = createHmac('sha256', secret).update(canonicalJSON(payload)).digest('hex')
    if (!safeHexEqual(sig, expected)) {
      warnDropOnce(channel, 'signature mismatch')
      return null
    }
    // SECURITY: a valid signature only proves the sender holds the secret, so the signed channel must be this one.
    if (!isUnbound) {
      const signedChannel = Reflect.get(payload, 'channel')
      if (typeof signedChannel !== 'string') {
        warnDropOnce(channel, 'malformed inner payload (channel)')
        return null
      }
      if (signedChannel !== channel) {
        warnDropOnce(channel, 'envelope was signed for a different channel')
        return null
      }
    }
    // Replay window check.
    const ts = Reflect.get(payload, 'ts')
    if (typeof ts !== 'number' || !Number.isFinite(ts)) {
      warnDropOnce(channel, 'missing or invalid ts')
      return null
    }
    const now = Date.now()
    const age = now - ts
    if (age > REPLAY_WINDOW_MS || age < -REPLAY_WINDOW_MS) {
      warnDropOnce(channel, 'replay window exceeded')
      return null
    }
    // SECURITY: in-window verbatim replay. The signature covers the payload and its per-publish nonce, so the same one
    // twice is the same publish twice, and anyone with channel access could otherwise repeat it for the whole window.
    // Keyed by `expected`, not `sig`: a captured `sig` with some letters upper-cased still verifies, and keyed by `sig`
    // each such spelling was applied again. It gets `ts` and the `now` the window was checked at, so it keeps the entry
    // for as long as the window lets the envelope through.
    // WARN: a 6.0.0 node signs no nonce, so its two publishes of one event in one millisecond still look like one.
    if (seenEnvelopes !== null && !seenEnvelopes.accept(expected, ts, now)) {
      warnDropOnce(channel, 'replayed envelope (this signature was already applied)')
      return null
    }
    // Shape-check inner payload.
    return extractInstanceAndEvent<TRole>(payload, channel, warnDropOnce, 'inner')
  }

  // Legacy unsigned envelope: only allowed when no secret is configured.
  if (secret !== null) {
    warnDropOnce(channel, 'unsigned message with secret configured')
    return null
  }
  return extractInstanceAndEvent<TRole>(parsed, channel, warnDropOnce, 'legacy')
}

/**
 * Extracts `{ instanceId, event }` from a decoded payload, or reports the drop and returns `null`.
 * Shared by `parseIncoming`'s signed and legacy shapes, which differ only in which decoded object holds the
 * fields and the label their drop reasons carry.
 */
function extractInstanceAndEvent<TRole extends string>(
  source: object,
  channel: string,
  warnDropOnce: (channel: string, reason: string) => void,
  label: 'inner' | 'legacy',
): { instanceId: string; event: IamEngineTypes.IInvalidateEvent<TRole> } | null {
  const instanceId = Reflect.get(source, 'instanceId')
  if (typeof instanceId !== 'string') {
    warnDropOnce(channel, `malformed ${label} payload (instanceId)`)
    return null
  }
  const ev = Reflect.get(source, 'event')
  if (!isApplicableEvent<TRole>(ev)) {
    warnDropOnce(channel, `malformed ${label} payload (event)`)
    return null
  }
  return { event: ev, instanceId }
}

function generateInstanceId(): string {
  if (typeof globalThis.crypto?.randomUUID === 'function') return globalThis.crypto.randomUUID()
  return `iam-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`
}
