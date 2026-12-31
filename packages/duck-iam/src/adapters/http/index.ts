import { type IamKnownOptions, type IamOptionsProblem, iamReadOptions } from '../../core/config/read-options'
import { fail, throwIamError } from '../../core/errors'
import type { AccessControl, IamAdapter, IamPrimitives, IamRequest } from '../../core/types'
import { parsePolicyRow, parseRoleRow, validatePolicy, validateRole } from '../../core/validate'
import { iamAssertNoAssignOptions } from '../../shared/assign-options'
import { iamAssertAttributesParam, iamNarrowAttributes } from '../../shared/attributes'
import { iamSteadyNow } from '../../shared/cache'
import { iamIsPlainRecord } from '../../shared/plain-object'
import { iamRowErrorReporter } from '../../shared/row-error-reporter'
import { iamSavablePolicyCopy, iamSavableRoleCopy, iamUnreadablePolicy, iamUnreadableRole } from '../../shared/rows'
import { iamAssertAssignableScope } from '../../shared/scope'
import { iamAsRoleLiteral, iamAsScopeLiteral } from '../../shared/tenant-literals'
import { isWellFormedText } from '../../shared/well-formed'

/** Brand symbol marking an error as retry-eligible. Internal to this adapter. */
const TRANSIENT = Symbol('duck-iam.http.transient')

/** Tags an Error as transient so `isTransientError` will pick it up. Returns the same instance. */
function makeTransient<T extends Error>(err: T): T {
  Reflect.set(err, TRANSIENT, true)
  return err
}

/**
 * True if a read should be retried after the error: tagged {@link TRANSIENT}, a fetch `AbortError`/`TypeError`,
 * or a Node socket code (`ECONNRESET`, `ECONNREFUSED`, `ETIMEDOUT`, `ENOTFOUND`). A write also needs {@link neverSent}.
 */
function isTransientError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false
  if (Reflect.get(err, TRANSIENT) === true) return true
  const name = Reflect.get(err, 'name')
  if (name === 'AbortError' || name === 'TypeError') return true
  const code = Reflect.get(err, 'code')
  return code === 'ECONNRESET' || code === 'ECONNREFUSED' || code === 'ETIMEDOUT' || code === 'ENOTFOUND'
}

/** Errors thrown before the request was handed to `fetch`. A set, so an error object of the caller's is not written to. */
const NOT_SENT = new WeakSet<object>()

/** Marks `err` as thrown before the request went out, such as by `headers`. Returns it. */
function notSent(err: unknown): unknown {
  if (typeof err === 'object' && err !== null) NOT_SENT.add(err)
  return err
}

/** Socket codes that come before a request can reach the server: a refused connection, a name that does not resolve. */
const BEFORE_THE_SERVER: ReadonlySet<unknown> = new Set(['ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN'])

/**
 * True if the request cannot have reached the server: it failed before it went out, or the error, or the `cause` that
 * Node's own fetch wraps it in, is a refused connection or a name that does not resolve.
 * SECURITY: only such a write is sent again. A connection cut after the request went out, or a timeout, can come after
 * the server applied it.
 */
function neverSent(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false
  if (NOT_SENT.has(err)) return true
  const cause: unknown = Reflect.get(err, 'cause')
  return (
    BEFORE_THE_SERVER.has(Reflect.get(err, 'code')) ||
    (!!cause && typeof cause === 'object' && BEFORE_THE_SERVER.has(Reflect.get(cause, 'code')))
  )
}

/**
 * Settles as `work` does, or rejects with `signal`'s reason once it aborts, whichever comes first. A value that comes
 * after the abort goes to `discard`, so it can be released.
 * SECURITY: the adapter's bounds hold without the help of `fetch`. Node's own fetch, asked for `redirect: 'error'` as
 * up to 6.0.0, lost the link from the signal to the request when a garbage collection ran while the body was read, and
 * the abort then never reached the read, which went on past `timeoutMs` and `adapterTimeoutMs`.
 */
function untilAborted<T>(work: Promise<T>, signal: AbortSignal | undefined, discard?: (late: T) => void): Promise<T> {
  if (signal === undefined) return work
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => reject(signal.reason)
    if (signal.aborted) onAbort()
    else signal.addEventListener('abort', onAbort, { once: true })
    work.then(
      (value) => {
        signal.removeEventListener('abort', onAbort)
        if (signal.aborted) discard?.(value)
        else resolve(value)
      },
      (err: unknown) => {
        signal.removeEventListener('abort', onAbort)
        reject(err)
      },
    )
  })
}

/**
 * `text`, a URL that cannot be parsed, with everything before its last `@` taken out but an `http:` or `https:` and the
 * slashes after it. Where the user and password begin cannot be told in such a text, so all of it goes.
 */
function withoutUserinfo(text: string): string {
  const at = text.lastIndexOf('@')
  if (at === -1) return text
  const scheme = /^\s*https?:[/\\]*/i.exec(text)?.[0] ?? ''
  return `${scheme.trim()}${text.slice(at + 1)}`
}

/**
 * The user and password of every URL in a text, as WHATWG reads one: after a scheme and any slashes or backslashes, up
 * to the last `@` before the path, query or fragment.
 */
const URL_USERINFO = /([a-z][a-z\d+.-]*:[/\\]*)[^/\\?#\s]*@/gi

/** Bytes of `text` in UTF-8. */
function utf8Length(text: string): number {
  return new TextEncoder().encode(text).length
}

/** `text` decoded as a URL component, or `text` itself when it is not one. */
function decoded(text: string): string {
  try {
    return decodeURIComponent(text)
  } catch {
    return text
  }
}

/**
 * Takes the user and password of `baseUrl` out of a text: `user:password@` and `user@`, as written and decoded, then any
 * other place a password of 8 characters or more is, which becomes `***`. A shorter one would turn ordinary words into
 * `***` too. `null` when `baseUrl` holds neither.
 */
function userinfoRedactor(baseUrl: string): ((text: string) => string) | null {
  const parsed = new URL(baseUrl)
  if (parsed.username === '' && parsed.password === '') return null
  const start = baseUrl.indexOf('//') + 2
  const authorityEnd = baseUrl.slice(start).search(/[/?#\\]/)
  const authority = authorityEnd === -1 ? baseUrl.slice(start) : baseUrl.slice(start, start + authorityEnd)
  const written = authority.slice(0, authority.lastIndexOf('@'))
  const user = parsed.username
  const password = parsed.password
  const forms = [written, `${user}:${password}`, `${decoded(user)}:${decoded(password)}`, user, decoded(user)]
    .filter((form, i, all) => form !== '' && form !== ':' && all.indexOf(form) === i)
    .sort((a, b) => b.length - a.length)
    .map((form) => `${form}@`)
  const secrets = [password, decoded(password)].filter(
    (secret, i, all) => secret.length >= 8 && all.indexOf(secret) === i,
  )
  return (text) => {
    let out = text
    for (const form of forms) out = out.split(form).join('')
    out = out.replace(URL_USERINFO, '$1')
    for (const secret of secrets) out = out.split(secret).join('***')
    return out
  }
}

/** How many objects down {@link scrubbed} copies; what lies deeper becomes {@link TOO_DEEP}. */
const MAX_SCRUB_DEPTH = 8

/** What stands for a value {@link scrubbed} did not reach, so it is never handed on as it was. */
const TOO_DEEP = '[redacted: too deep]'

/** What stands for an object {@link scrubbed} cannot walk, under a {@link IScrubWalk}. */
const NOT_WALKED = '[redacted: not walked]'

/**
 * What a {@link scrubbed} copy found, for a caller that must know the copy holds every text of the original.
 * `incomplete` is set when the walk stopped at {@link MAX_SCRUB_DEPTH}, met an object whose contents are not its own
 * fields (a `Map`, a `Set`, a `Headers`, a `Request`, any object of a class that is no error), or a getter or a proxy
 * that threw. With `namesToo`, `code` and `name` are redacted as well.
 */
interface IScrubWalk {
  incomplete: boolean
  readonly namesToo: boolean
}

/**
 * `value` with `redact` run over every text it carries, own fields, symbol-keyed ones, causes and arrays included, as a
 * copy with the same prototype. A `name`, `message` and `stack` read off a prototype, as a `DOMException` keeps them,
 * become own fields of the copy. A `code` and a `name` stay as they are, unless `walk.namesToo`, since callers and the
 * engine tell errors apart by them.
 * SECURITY: fails closed. An object past {@link MAX_SCRUB_DEPTH} becomes {@link TOO_DEEP}, one met again, as in a
 * cycle, is its copy, and one a proxy keeps from being walked becomes {@link NOT_WALKED}, so no part of the original is
 * handed on. Under `walk`, an object whose contents are not its own fields becomes {@link NOT_WALKED} too, and `walk`
 * says when any of these happened.
 */
function scrubbed(
  value: unknown,
  redact: (text: string) => string,
  depth: number,
  seen: WeakMap<object, unknown> = new WeakMap(),
  walk?: IScrubWalk,
): unknown {
  if (typeof value === 'string') return redact(value)
  if (typeof value !== 'object' || value === null) return value
  const met = seen.get(value)
  if (met !== undefined) return met
  if (depth >= MAX_SCRUB_DEPTH) {
    if (walk !== undefined) walk.incomplete = true
    return TOO_DEEP
  }
  try {
    if (Array.isArray(value)) {
      const items: unknown[] = []
      seen.set(value, items)
      for (const item of value) items.push(scrubbed(item, redact, depth + 1, seen, walk))
      return items
    }
    if (walk !== undefined && !holdsItsContents(value)) {
      walk.incomplete = true
      return NOT_WALKED
    }
    const copy: object = Object.create(Object.getPrototypeOf(value))
    seen.set(value, copy)
    const keys: PropertyKey[] = Reflect.ownKeys(value)
    for (const key of ['name', 'message', 'stack']) if (!keys.includes(key)) keys.push(key)
    for (const key of keys) {
      const own = Object.getOwnPropertyDescriptor(value, key)
      let given: unknown
      try {
        given = own !== undefined && 'value' in own ? own.value : Reflect.get(value, key)
      } catch {
        if (walk !== undefined) walk.incomplete = true
        given = undefined
      }
      if (own === undefined && typeof given !== 'string') continue
      const named = key === 'code' || key === 'name'
      const kept =
        named && walk?.namesToo !== true
          ? given
          : named && typeof given === 'string'
            ? redact(given)
            : scrubbed(given, redact, depth + 1, seen, walk)
      Object.defineProperty(copy, key, {
        configurable: true,
        enumerable: own?.enumerable ?? false,
        value: kept,
        writable: true,
      })
    }
    return copy
  } catch {
    // A proxy whose trap threw: nothing more of it can be read, so none of it is handed on.
    if (walk !== undefined) walk.incomplete = true
    return NOT_WALKED
  }
}

/**
 * Whether `value` holds what it carries in its own fields: a plain object, or an error of any realm, a `DOMException`
 * included. A `Map`, a `Set`, a `Headers`, a `Request` or an object of another class may keep text where a walk of its
 * fields does not reach.
 */
function holdsItsContents(value: object): boolean {
  const proto: unknown = Object.getPrototypeOf(value)
  if (proto === Object.prototype || proto === null || value instanceof Error) return true
  const tag = Object.prototype.toString.call(value)
  return tag === '[object Error]' || tag === '[object DOMException]'
}

/**
 * Whether `res` is a redirect, which the adapter refuses: a 3xx, as Node, Bun and workerd give one under
 * `redirect: 'manual'`, or the `opaqueredirect` with status 0 a browser gives instead.
 */
function isRedirect(res: Response): boolean {
  return res.type === 'opaqueredirect' || res.status === 0 || (res.status >= 300 && res.status < 400)
}

/**
 * Whether this platform's `Request` takes `cache: 'no-store'`. One with no `Request`, under a `fetch` of the caller's,
 * is sent the field.
 */
function platformTakesNoStore(): boolean {
  if (typeof globalThis.Request !== 'function') return true
  try {
    new globalThis.Request('http://127.0.0.1/', { cache: 'no-store' })
    return true
  } catch {
    return false
  }
}

/** Releases the connection of a response nobody will read. */
function discardResponse(res: Response): void {
  void Promise.resolve()
    .then(() => res.body?.cancel())
    .catch(() => {})
}

/**
 * `headers` as the adapter sends them: a plain object, of prototype `Object.prototype` or none, whose keys are all
 * enumerable text naming a header, each value text of one line. Anything else throws `IAM_HTTP_OPTION_INVALID`, before
 * a request.
 * SECURITY: the adapter spread the headers into a plain object, which keeps own enumerable fields only, so a token in a
 * `Headers` object, a `Map`, a class getter or an inherited field was never sent, and every check was denied with
 * nothing pointing at the headers. And a fetch quotes a name or a value it refuses whole in its `TypeError`, which
 * reached `onError` and `healthCheck().lastError`: Node's for a line break inside the value, such as a wrapped base64
 * Basic credential, and others for any control character or a character above U+00FF, such as U+200B pasted with a
 * token. So every name must be an HTTP token, and every value is refused for what any fetch refuses. The refusal names
 * a header whose name is a token, never a value.
 * NOTE: space and line breaks at either end are taken off by fetch, so a token read from a file with its newline is
 * sent as before.
 */
function sendableHeaders(headers: unknown): Record<string, string> {
  if (!isPlainTextRecord(headers)) {
    return throwIamError('IAM_HTTP_OPTION_INVALID', {
      constraint: 'a plain object of header names to text',
      field: 'headers',
      got: describeHeaders(headers),
    })
  }
  for (const name of Object.keys(headers)) {
    if (!HTTP_TOKEN.test(name)) {
      throwIamError('IAM_HTTP_OPTION_INVALID', {
        constraint: "header names that are HTTP tokens: letters, digits and !#$%&'*+-.^_`|~",
        field: 'headers',
        got: 'a header name that is not an HTTP token',
      })
    }
    const value: unknown = Reflect.get(headers, name)
    if (typeof value !== 'string') {
      throwIamError('IAM_HTTP_OPTION_INVALID', {
        constraint: 'a plain object of header names to text',
        field: 'headers',
        got: `a ${typeof value} value`,
      })
    }
    if (!sendableValue(value)) {
      throwIamError('IAM_HTTP_OPTION_INVALID', {
        constraint: 'one line of text from U+0020 to U+00FF, tab included, with no DEL and no other control character',
        field: `headers.${name}`,
        got: 'a character a header value cannot hold',
      })
    }
  }
  return headers as Record<string, string>
}

/** A header name as HTTP takes one: a `token` of RFC 9110. */
const HTTP_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/

/**
 * Whether `value` is an object of prototype `Object.prototype`, of any realm, or none, whose own keys are all
 * enumerable text. A symbol key is refused here, where an attribute bag leaves it out: the adapter sends the headers as
 * they are, and a fetch's `Headers` throws on one at every request.
 */
function isPlainTextRecord(value: unknown): value is object {
  return iamIsPlainRecord(value) && Object.getOwnPropertySymbols(value).length === 0
}

/** What a `headers` value that is no plain object is, as a refusal names it. Never the value itself. */
function describeHeaders(value: unknown): string {
  if (value === null) return 'null'
  if (Array.isArray(value)) return 'an array'
  if (typeof value !== 'object') return `a ${typeof value}`
  if (typeof Headers === 'function' && value instanceof Headers) return 'a Headers object'
  if (value instanceof Map) return 'a Map'
  return 'an object that is not plain'
}

/**
 * Whether every fetch takes `value` as a header value once the space and line breaks it takes off either end are gone:
 * no character above U+00FF, no DEL, and no control character but tab.
 */
function sendableValue(value: string): boolean {
  let start = 0
  let end = value.length
  while (start < end && isHttpWhitespace(value.charCodeAt(start))) start++
  while (end > start && isHttpWhitespace(value.charCodeAt(end - 1))) end--
  for (let i = start; i < end; i++) {
    const unit = value.charCodeAt(i)
    if (unit > 0xff || unit === 0x7f || (unit < 0x20 && unit !== 0x09)) return false
  }
  return true
}

/**
 * The header values each failed `fetch` was sent with, by the error it threw. Read by {@link IamHttpAdapter._safe} when
 * the error leaves the adapter, after the retry rules read the error as it was thrown.
 */
const SENT_HEADERS = new WeakMap<object, Record<string, string>>()

/**
 * `err`, a failure of the caller's `fetch` sent with `headers`, as it may leave the adapter: itself, when a walk of
 * every text it carries, `code` and `name` included, is complete and finds none of the header values sent. When a
 * value is found, the adapter's own `IAM_HTTP_OPTION_INVALID` for the headers, whose `cause` is a copy of `err` with
 * each such value as `***`. When the walk cannot be complete, that copy, in which each part it could not walk is
 * {@link NOT_WALKED}.
 * SECURITY: the check of {@link sendableHeaders} covers what the fetches known today refuse. A fetch that refuses a
 * value for another reason and quotes it would still hand a token to `onError` and `healthCheck().lastError`; this
 * fails closed on that. An error it cannot read whole is never handed on as it was.
 * PERF: runs only on a failed request. A value under 8 characters is not looked for, as it would match ordinary words.
 */
function withoutHeaderValues(err: unknown, headers: Record<string, string>): unknown {
  const secrets = headerSecrets(headers)
  if (secrets.length === 0) return err
  let held = false
  const redact = (text: string): string => {
    let out = text
    for (const secret of secrets) {
      if (!out.includes(secret)) continue
      held = true
      out = out.split(secret).join('***')
    }
    return out
  }
  const walk: IScrubWalk = { incomplete: false, namesToo: true }
  const copy = scrubbed(err, redact, 0, new WeakMap(), walk)
  if (!held && !walk.incomplete) return err
  if (!held) return copy
  const refused = fail('IAM_HTTP_OPTION_INVALID', {
    constraint: 'header values the fetch takes',
    field: 'headers',
    got: 'a value the fetch refused',
  })
  refused.cause = copy
  return refused
}

/** The texts of `headers`' values to keep out of an error: each value as given and trimmed, and each word of it. */
function headerSecrets(headers: Record<string, string>): string[] {
  const found = new Set<string>()
  for (const name of Object.keys(headers)) {
    const value = headers[name] as string
    for (const form of [value, value.trim(), ...value.split(/[\s,;]+/)]) if (form.length >= 8) found.add(form)
  }
  // The longest first, so a value is taken out whole before a word of it.
  return [...found].sort((a, b) => b.length - a.length)
}

/** Tab, LF, CR and space: what fetch takes off either end of a header value. */
function isHttpWhitespace(unit: number): boolean {
  return unit === 0x09 || unit === 0x0a || unit === 0x0d || unit === 0x20
}

/** Whether `headers` names a Content-Type, in any case. */
function namesContentType(headers: Record<string, string>): boolean {
  for (const name of Object.keys(headers)) if (name.toLowerCase() === 'content-type') return true
  return false
}

/** Combines AbortSignals into one that aborts when any does (request timeout, engine timeout, caller signal). */
function anySignal(signals: AbortSignal[]): AbortSignal | undefined {
  if (signals.length === 0) return undefined
  if (signals.length === 1) return signals[0]
  const ctrl = new AbortController()
  const onAbort = (reason: unknown) => ctrl.abort(reason)
  for (const sig of signals) {
    if (sig.aborted) {
      ctrl.abort(sig.reason)
      break
    }
    sig.addEventListener('abort', () => onAbort(sig.reason), { once: true })
  }
  return ctrl.signal
}
/** HTTP adapter integration types. Type-only namespace - zero bundle cost. */
export namespace IamHttp {
  /** Configuration for {@link IamHttpAdapter}: endpoint, fetch overrides, retry, and circuit-breaker tuning. */
  export interface IConfig {
    /** Specifies the base URL of the duck-iam API (e.g. `https://api.example.com/access`). */
    baseUrl: string
    /**
     * Called when an API row fails validation, just before the read throws.
     * SECURITY: rows fail closed - a dropped policy could be the one that denies, and a dropped role is what a
     * deny selects on, so neither is skipped.
     */
    onPolicyError?: IamAdapter.RowErrorHandler<'http'>
    /** Overrides the default `globalThis.fetch` implementation. */
    fetch?: typeof globalThis.fetch
    /**
     * Provides headers (e.g. auth tokens) merged into every request, over a `Content-Type: application/json` the
     * adapter adds unless they name one: a plain object of header names to text, or a function answering one before
     * each request.
     * SECURITY: anything else, such as a `Headers` object, a `Map` or a class, is refused with `IAM_HTTP_OPTION_INVALID`
     * (at construction, or before a request for what a function answers), as is a name that is not an HTTP token and a
     * value holding a control character but tab, DEL or a character above U+00FF, such as a line break inside it. The
     * refusal names the header, never its value, and a fetch error that quotes a value is refused the same way, with
     * the value taken out. Space and line breaks at either end are taken off, as fetch does.
     */
    headers?: Record<string, string> | (() => Record<string, string> | Promise<Record<string, string>>)
    /**
     * Per-request timeout in ms, the body included, layered with the engine's `adapterTimeoutMs` (first to fire wins).
     * Defaults to `5_000`; `0` relies on the engine timeout alone.
     */
    timeoutMs?: number
    /**
     * Retry attempts on transient failures (5xx, network errors, timeouts); 4xx is never retried. Defaults to `2`.
     * SECURITY: a write is sent again only when it cannot have reached the server: a refused connection, or a name that
     * does not resolve. Once any status has come back, a 5xx included, or after a cut connection or a timeout, it is
     * not, since a second copy could land after a later write. A write has one `timeoutMs` for all its tries, from
     * the call's start, and nothing goes out past it, as the engine has most likely reported it failed by then; with
     * `timeoutMs: 0` a write is tried once. A call stops trying, its backoff included, once the caller's signal aborts,
     * a write's `opts.signal` among them, and a call whose signal has aborted is not sent at all. A write already sent
     * runs on under `timeoutMs`; a read is aborted. A call the signal stopped before anything was sent is not counted
     * by the circuit breaker.
     */
    retries?: number
    /** Base backoff in ms: retry N waits `backoffMs * 2^(N-1)` (capped at 60 s) plus jitter. Defaults to `100`. */
    backoffMs?: number
    /**
     * Opens the circuit after this many consecutive failed requests; while open, requests reject until the cooldown.
     * SECURITY: an integer >= 1 (default `5`); `0` is refused at construction, so a bad env value cannot disable it.
     */
    circuitBreakerThreshold?: number
    /**
     * Cooldown in ms before one half-open probe goes through; success closes, failure re-opens. Default `30_000`.
     * A probe with no answer one cooldown on counts as failed, and the circuit opens again, so a request that hangs,
     * which `timeoutMs: 0` lets one do, cannot hold the probe's place. Timed on a steady clock, not the wall clock.
     */
    circuitBreakerCooldownMs?: number
    /**
     * Allowed `baseUrl` hosts, case-insensitive: a bare host matches any port, `host:port` only that port, the scheme's
     * default one included (`host:443` matches `https://host`).
     * SECURITY: SSRF defence in depth; construction throws on a mismatch, and omitting it logs a one-time warning.
     */
    allowedHosts?: string[]
    /**
     * Permits a `baseUrl` that is an IP literal outside the public internet: private, loopback, link-local, CGNAT,
     * multicast, reserved or documentation, or an IPv6 form carrying an IPv4. Defaults to `false`.
     * INFO: DNS names are not resolved (that would need sync I/O), so only `allowedHosts` constrains them.
     */
    allowPrivateHosts?: boolean
    /**
     * `false` tells the engine that the server's store keeps no grant windows. It changes no scope move: since 6.1.0 the
     * adapter moves a grant itself, in one `PATCH`, where the engine sent a `DELETE` and a `POST`. Under it
     * `getSubjectGrantBoundary` sends no request, and a scoped grant the server answers with a window throws.
     */
    storesGrantWindows?: boolean
  }
}

/** Every option of {@link IamHttp.IConfig}, which the constructor reads by name. */
const HTTP_OPTIONS: IamKnownOptions<IamHttp.IConfig> = {
  allowedHosts: true,
  allowPrivateHosts: true,
  backoffMs: true,
  baseUrl: true,
  circuitBreakerCooldownMs: true,
  circuitBreakerThreshold: true,
  fetch: true,
  headers: true,
  onPolicyError: true,
  retries: true,
  storesGrantWindows: true,
  timeoutMs: true,
}

/** Throws for a config `iamReadOptions` refuses: no object, or an option the adapter does not know. */
function refuseHttpOptions(problem: IamOptionsProblem): never {
  if (problem.reason === 'not-an-object') {
    return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
      constraint: 'an object of IamHttpAdapter options',
      field: 'config',
      got: problem.got,
    })
  }
  return throwIamError('IAM_ENGINE_INVALID_CONFIG', {
    constraint: 'an option of IamHttpAdapter',
    field: problem.key,
    got: 'unknown option',
    ...(problem.nearest !== undefined && { nearest: problem.nearest }),
  })
}

/** One-time latch for the omitted-`allowedHosts` warning; module-level so repeated constructions do not spam. */
const _ALLOWED_HOSTS_WARNED = { fired: false }

/** One-time latch for the warning about a user or password in `baseUrl`. */
const _USERINFO_WARNED = { fired: false }

/** RFC 1918, RFC 6598, RFC 5735 and the ranges that are not routable on the public internet. */
const V4_BLOCKED: Array<{ mask: number; net: number }> = [
  { mask: 0xff000000, net: 0x00000000 }, // 0.0.0.0/8 this network
  { mask: 0xff000000, net: 0x0a000000 }, // 10.0.0.0/8
  { mask: 0xffc00000, net: 0x64400000 }, // 100.64.0.0/10 cgnat
  { mask: 0xff000000, net: 0x7f000000 }, // 127.0.0.0/8 loopback
  { mask: 0xffff0000, net: 0xa9fe0000 }, // 169.254.0.0/16 link-local, incl. 169.254.169.254
  { mask: 0xfff00000, net: 0xac100000 }, // 172.16.0.0/12
  { mask: 0xffffff00, net: 0xc0000000 }, // 192.0.0.0/24 ietf protocol assignments
  { mask: 0xffffff00, net: 0xc0000200 }, // 192.0.2.0/24 documentation, RFC 5737 TEST-NET-1
  { mask: 0xffff0000, net: 0xc0a80000 }, // 192.168.0.0/16
  { mask: 0xfffe0000, net: 0xc6120000 }, // 198.18.0.0/15 benchmarking
  { mask: 0xffffff00, net: 0xc6336400 }, // 198.51.100.0/24 documentation, RFC 5737 TEST-NET-2
  { mask: 0xffffff00, net: 0xcb007100 }, // 203.0.113.0/24 documentation, RFC 5737 TEST-NET-3
  { mask: 0xf0000000, net: 0xe0000000 }, // 224.0.0.0/4 multicast
  { mask: 0xf0000000, net: 0xf0000000 }, // 240.0.0.0/4 reserved, incl. 255.255.255.255
]

/** Parses a dotted-quad into a 32-bit number, or `null` when the string is not one. */
function _parseIpv4(host: string): number | null {
  const parts = host.split('.')
  if (parts.length !== 4) return null
  let value = 0
  for (const part of parts) {
    if (part.length === 0 || part.length > 3 || !/^[0-9]+$/.test(part)) return null
    const octet = Number(part)
    if (octet > 255) return null
    value = value * 256 + octet
  }
  return value >>> 0
}

/** Parses an IPv6 literal, with or without brackets, into its eight hextets, or `null` when it is not one. */
function _parseIpv6(host: string): number[] | null {
  let text = host
  if (text.startsWith('[') && text.endsWith(']')) text = text.slice(1, -1)
  const zone = text.indexOf('%')
  if (zone !== -1) text = text.slice(0, zone)
  if (!text.includes(':')) return null

  const [head, tail, ...rest] = text.split('::')
  if (rest.length > 0 || head === undefined) return null

  const expand = (group: string): number[] | null => {
    if (group === '') return []
    const out: number[] = []
    const pieces = group.split(':')
    for (const [i, piece] of pieces.entries()) {
      // A trailing dotted-quad occupies the last two hextets (`::ffff:1.2.3.4`).
      if (i === pieces.length - 1 && piece.includes('.')) {
        const v4 = _parseIpv4(piece)
        if (v4 === null) return null
        out.push(v4 >>> 16, v4 & 0xffff)
        continue
      }
      if (!/^[0-9a-f]{1,4}$/i.test(piece)) return null
      out.push(Number.parseInt(piece, 16))
    }
    return out
  }

  const left = expand(head)
  const right = tail === undefined ? [] : expand(tail)
  if (left === null || right === null) return null
  if (tail === undefined) return left.length === 8 ? left : null
  const gap = 8 - left.length - right.length
  if (gap < 1) return null
  return [...left, ...Array.from({ length: gap }, () => 0), ...right]
}

/** Whether parsed hextets fall outside the public internet. */
function _isBlockedIpv6(h: number[]): boolean {
  const [h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0, h5 = 0] = h
  if (h.every((x) => x === 0)) return true // ::
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) return true // ::1 and ::a.b.c.d
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0xffff) return true // ::ffff:0:0/96
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0xffff && h5 === 0) return true // ::ffff:0:0:0/96 siit
  if ((h0 & 0xfe00) === 0xfc00) return true // fc00::/7 unique-local
  if ((h0 & 0xffc0) === 0xfe80) return true // fe80::/10 link-local
  if ((h0 & 0xffc0) === 0xfec0) return true // fec0::/10 site-local, deprecated but still routed where configured
  if ((h0 & 0xff00) === 0xff00) return true // ff00::/8 multicast
  if (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0) return true // 100::/64 discard-only
  if (h0 === 0x0064 && h1 === 0xff9b) return true // 64:ff9b::/32 nat64
  if (h0 === 0x2002) return true // 2002::/16 6to4
  if (h0 === 0x2001 && h1 === 0x0000) return true // 2001::/32 teredo
  if (h0 === 0x2001 && h1 === 0x0002 && h2 === 0) return true // 2001:2::/48 benchmarking, RFC 5180
  if (h0 === 0x2001 && h1 === 0x0db8) return true // 2001:db8::/32 documentation, RFC 3849
  if (h0 === 0x3fff && (h1 & 0xf000) === 0) return true // 3fff::/20 documentation, RFC 9637
  if (h0 === 0x5f00) return true // 5f00::/16 srv6 segment ids, RFC 9602
  return false
}

/**
 * True for an IP literal outside the public internet; DNS names return `false`.
 * SECURITY: an IPv6 form that carries an IPv4 (mapped, compatible, SIIT, 6to4, NAT64, Teredo) is refused whole, so
 * no unwrapping can miss a private address inside one.
 */
function _isPrivateHost(hostname: string): boolean {
  const host = hostname.endsWith('.') ? hostname.slice(0, -1) : hostname
  const v4 = _parseIpv4(host)
  if (v4 !== null) return V4_BLOCKED.some((range) => (v4 & range.mask) >>> 0 === range.net)
  const v6 = _parseIpv6(host)
  return v6 !== null && _isBlockedIpv6(v6)
}

/** Lowercase, strip trailing FQDN dot, IDN -> punycode via `new URL`; invalid input falls back to lowercased input. */
function _normaliseHostForAllowlist(host: string): string {
  let h = host.toLowerCase()
  if (h.endsWith('.')) h = h.slice(0, -1)
  // Fast path: pure ASCII needs no IDN conversion.
  // biome-ignore lint/suspicious/noControlCharactersInRegex: explicit ASCII range check.
  if (/^[\x00-\x7f]*$/.test(h)) return h
  try {
    return new URL(`http://${h}`).hostname
  } catch {
    return h
  }
}

/** Longest id this adapter puts in a URL path; past this a server is more likely to truncate or reject than serve. */
const MAX_ID_LENGTH = 1024

/**
 * Longest revoke URL, in bytes, a grant may need. Node's server takes 16 KiB of request line and headers, and nginx's
 * default header buffers 8 KiB, so a longer URL is refused there with a 431 or a 414.
 */
const MAX_REVOKE_URL_BYTES = 8192

/**
 * One URL path segment from an id; reads and writes share it, so a write cannot store an id no read can fetch.
 * SECURITY: separators and all-dot segments are refused, not encoded, since some servers decode `%2F` before routing.
 */
function segment(value: string, field: string): string {
  if (typeof value !== 'string' || value === '') {
    throwIamError('IAM_HTTP_ID_INVALID', { field, reason: 'empty' })
  }
  if (value.includes('/') || value.includes('\\')) {
    throwIamError('IAM_HTTP_ID_INVALID', { field, reason: 'separator' })
  }
  if (value.length > MAX_ID_LENGTH) {
    throwIamError('IAM_HTTP_ID_INVALID', { field, reason: 'too-long', length: value.length })
  }
  // SECURITY: the length, never the id: a refusal reaches logs and `onError`, and up to 6.0.0 this one copied the id
  // whole into its meta at any length.
  if (/^\.+$/.test(value)) {
    throwIamError('IAM_HTTP_ID_INVALID', { field, reason: 'dot-segment', length: value.length })
  }
  return inUrl(value, field)
}

/**
 * `value` percent-encoded for a URL.
 * NOTE: half of a surrogate pair has no UTF-8 form, so `encodeURIComponent` would throw a bare `URIError`. Sending
 * U+FFFD in its place would name another id, so it is refused with the adapter's code, before any request.
 */
function inUrl(value: string, field: string): string {
  if (!isWellFormedText(value)) throwIamError('IAM_HTTP_ID_INVALID', { field, reason: 'not-well-formed' })
  return encodeURIComponent(value)
}

/** Rejects an id the read path could never fetch back; `savePolicy`/`saveRole` send it in the body, not the path. */
function assertReadableId(id: unknown, field: string): void {
  if (typeof id !== 'string') {
    throwIamError('IAM_HTTP_ID_INVALID', { field, reason: 'empty' })
  }
  segment(id, field)
}

/** Best-effort row id for error context: the row's own string `id`, else the caller's fallback. */
function rowIdOf(row: unknown, fallback: string): string {
  return typeof row === 'object' && row !== null && 'id' in row && typeof row.id === 'string' ? row.id : fallback
}

/**
 * The only request fields {@link IamHttpAdapter} sets; see `_request`.
 * NOTE: narrower than `RequestInit` on purpose: spreading a `Headers` instance yields `{}` and would drop auth headers.
 */
interface IHttpInit {
  readonly method?: string
  readonly body?: string
}

/**
 * One attempt that got a status below 500: what the reader made of the answer (`value`), the error the answer is, such
 * as a 4xx or a body that is not JSON (`error`), or the error that cut the body off after the status, the network or
 * an abort (`cut`). The circuit breaker counts the first two as the server answering.
 */
type IAnswer<T> =
  | { readonly kind: 'value'; readonly value: T }
  | { readonly kind: 'error'; readonly error: unknown }
  | { readonly kind: 'cut'; readonly error: unknown }
  /** The caller's signal ended the attempt before anything was sent: no answer the server owed, so not counted. */
  | { readonly kind: 'stopped'; readonly error: unknown }

/** The half-open probe of the circuit breaker, by identity: when it started, on the steady clock. */
interface IProbe {
  readonly since: number
}

/** Reads an answer within the attempt: it stops, with the signal's reason, once `signal` aborts. */
type IReader<T> = (res: Response, signal: AbortSignal | undefined) => Promise<T>

/**
 * Backs the access store with a remote HTTP API, adding per-request timeout, backoff retry, and a circuit breaker.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @example
 * ```ts
 * const adapter = new IamHttpAdapter({
 *   baseUrl: 'https://api.example.com/access',
 *   headers: { Authorization: 'Bearer ...' },
 * })
 * ```
 */
export class IamHttpAdapter<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
> implements IamAdapter.IAdapter<TAction, TResource, TRole, TScope>
{
  private _baseUrl: string
  /**
   * Takes the user and password of `baseUrl` out of a text, or `null` when it has none.
   * SECURITY: Node's fetch refuses such a URL and quotes it whole in its `TypeError`, which reached `onError`, that the
   * production guide sends to Sentry, and `lastError`, that the `/healthz` samples answer.
   */
  private _redact: ((text: string) => string) | null
  private _fetch: typeof globalThis.fetch
  private _headers: IamHttp.IConfig['headers']
  private _timeoutMs: number
  private _retries: number
  private _backoffMs: number
  private _cbThreshold: number
  private _cbCooldownMs: number
  private _reportPolicyError: (err: Error, rowId: string) => void
  // Circuit-breaker state. closed -> too many transients -> open -> cooldown
  // expires -> half-open -> success closes / failure re-opens.
  private _cbConsecutiveFailures = 0
  /**
   * When the circuit opened, on the steady clock ({@link iamSteadyNow}).
   * SECURITY: on the wall clock, a clock stepped back kept the circuit open, every check denied, and one stepped
   * forward half-opened it early.
   */
  private _cbOpenedAt: number | null = null
  /** The half-open probe in flight, and when it started on the steady clock; `null` when none is. */
  private _cbProbe: IProbe | null = null
  /** See {@link IamHttpAdapter._sendsNoStore}; `undefined` until the first request asks. */
  private _noStore: boolean | undefined
  /** See {@link IamHttp.IConfig.storesGrantWindows}: the server's store may keep windows unless told otherwise. */
  readonly storesGrantWindows: boolean

  /**
   * Creates a new HTTP adapter; throws on an invalid `baseUrl` or tuning option.
   * SECURITY: each option is read by name, a getter of a class included, and one the adapter does not know is refused
   * (`IAM_ENGINE_INVALID_CONFIG`, with `nearest`): up to 6.0.0 a misspelt `allowedHost` was ignored, and any host was
   * allowed.
   */
  constructor(options: IamHttp.IConfig) {
    const config = iamReadOptions<IamHttp.IConfig>(options, HTTP_OPTIONS, refuseHttpOptions)
    const windows: unknown = config.storesGrantWindows
    if (windows !== undefined && typeof windows !== 'boolean') {
      throwIamError('IAM_HTTP_OPTION_INVALID', {
        constraint: 'boolean',
        field: 'storesGrantWindows',
        got: typeof windows,
      })
    }
    this.storesGrantWindows = windows !== false
    this._baseUrl = IamHttpAdapter._validateBaseUrl(config)
    this._redact = userinfoRedactor(this._baseUrl)
    if (this._redact !== null && !_USERINFO_WARNED.fired) {
      _USERINFO_WARNED.fired = true
      console.warn(
        '[@gentleduck/iam:http] `baseUrl` holds a user or a password. Node and workerd refuse to fetch such a URL, so every request fails there. Pass credentials in `headers`, such as `Authorization: Basic ...`. Errors from this adapter leave them out.',
      )
    }
    this._fetch = config.fetch ?? globalThis.fetch.bind(globalThis)
    const headers = config.headers
    this._headers =
      headers === undefined || headers === null || typeof headers === 'function' ? headers : sendableHeaders(headers)
    // SECURITY: past what `setTimeout` takes, the timer runs after 1 ms and every request times out at once.
    this._timeoutMs = IamHttpAdapter._number('timeoutMs', config.timeoutMs, 5_000, { max: 2_147_483_647, min: 0 })
    this._retries = IamHttpAdapter._number('retries', config.retries, 2, { integer: true, min: 0 })
    this._backoffMs = IamHttpAdapter._number('backoffMs', config.backoffMs, 100, { min: 0 })
    // NOTE: `min: 1` refuses a value that would disable the breaker; the `<= 0` branches in `_circuitState` and
    // `_onCircuitFailure` are unreachable through config, not a supported off switch.
    this._cbThreshold = IamHttpAdapter._number('circuitBreakerThreshold', config.circuitBreakerThreshold, 5, {
      integer: true,
      min: 1,
    })
    this._cbCooldownMs = IamHttpAdapter._number('circuitBreakerCooldownMs', config.circuitBreakerCooldownMs, 30_000, {
      min: 0,
    })
    this._reportPolicyError = iamRowErrorReporter('http', config.onPolicyError)
  }

  /**
   * Reads a numeric option: `undefined` takes `fallback`; otherwise it must be finite, >= `min`, <= `max` when given, and
   * integral if asked.
   * SECURITY: `retries: NaN` would send no request and `timeoutMs: NaN` would abort every one, so both throw here.
   */
  private static _number(
    name: string,
    value: number | undefined,
    fallback: number,
    bounds: { min: number; max?: number; integer?: boolean },
  ): number {
    if (value === undefined) return fallback
    const ok =
      typeof value === 'number' &&
      Number.isFinite(value) &&
      value >= bounds.min &&
      (bounds.max === undefined || value <= bounds.max) &&
      (bounds.integer !== true || Number.isInteger(value))
    if (!ok) {
      const most = bounds.max === undefined ? '' : ` and <= ${bounds.max}`
      throwIamError('IAM_HTTP_OPTION_INVALID', {
        field: name,
        got: JSON.stringify(value),
        constraint: `finite ${bounds.integer === true ? 'integer' : 'number'} >= ${bounds.min}${most}`,
      })
    }
    return value
  }

  /**
   * Validates `baseUrl` and returns it as given, minus one trailing `/`.
   * SECURITY: http(s) only, no query or fragment, host in `allowedHosts`, and no private IP unless allowed.
   */
  private static _validateBaseUrl(config: IamHttp.IConfig): string {
    let parsed: URL
    try {
      parsed = new URL(config.baseUrl)
    } catch {
      throwIamError('IAM_HTTP_BASE_URL_INVALID', { reason: 'unparseable', baseUrl: withoutUserinfo(config.baseUrl) })
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throwIamError('IAM_HTTP_BASE_URL_INVALID', { reason: 'bad-scheme', scheme: parsed.protocol })
    }
    // Tested on the raw string too: `new URL('https://h/iam?').search` is `''`, so a trailing bare `?` -
    // what a URL builder emits for empty search params - would otherwise pass this guard.
    if (parsed.search || parsed.hash || config.baseUrl.includes('?') || config.baseUrl.includes('#')) {
      throwIamError('IAM_HTTP_BASE_URL_INVALID', { reason: 'has-query-or-fragment' })
    }
    if (config.allowedHosts && config.allowedHosts.length > 0) {
      // Two arms: bare hostname (any port) vs `hostname:port` (exact match).
      // Both sides normalised: lower-case, no FQDN trailing dot, IDN punycoded.
      const urlHostname = _normaliseHostForAllowlist(parsed.hostname)
      // The port as the request uses it. `URL` drops the scheme's default one, so an entry naming `host:443` never
      // matched `https://host`, and construction refused the host it named.
      const urlHost = `${urlHostname}:${parsed.port || (parsed.protocol === 'https:' ? '443' : '80')}`
      const normEntries = config.allowedHosts.map((h) => {
        const lower = h.toLowerCase()
        const ci = lower.lastIndexOf(':')
        if (ci > 0 && !lower.startsWith('[') && /^\d+$/.test(lower.slice(ci + 1))) {
          return `${_normaliseHostForAllowlist(lower.slice(0, ci))}:${lower.slice(ci + 1)}`
        }
        return _normaliseHostForAllowlist(lower)
      })
      const matched = normEntries.some((entry) => entry === urlHostname || entry === urlHost)
      if (!matched) {
        throwIamError('IAM_HTTP_BASE_URL_INVALID', { reason: 'host-not-allowed', host: parsed.host })
      }
    } else if (!_ALLOWED_HOSTS_WARNED.fired) {
      _ALLOWED_HOSTS_WARNED.fired = true
      console.warn(
        '[@gentleduck/iam:http] `allowedHosts` not set - any host accepted. Pass `init.allowedHosts` for SSRF defense in depth.',
      )
    }
    if (!config.allowPrivateHosts && _isPrivateHost(parsed.hostname)) {
      throwIamError('IAM_HTTP_BASE_URL_INVALID', { reason: 'private-host', host: parsed.hostname })
    }
    return config.baseUrl.replace(/\/$/, '')
  }

  /**
   * Breaker state: closed passes, open rejects until the cooldown elapses, half-open allows one probe at a time.
   * `_fetchWithRetry` enforces it; the probe's outcome closes or re-opens the circuit.
   */
  private _circuitState(): 'closed' | 'open' | 'half-open' {
    if (this._cbThreshold <= 0 || this._cbOpenedAt === null) return 'closed'
    return iamSteadyNow() - this._cbOpenedAt < this._cbCooldownMs ? 'open' : 'half-open'
  }

  /**
   * The probe `_fetchWithRetry` may send while half-open, or a throw: `half-open-busy` while another is in flight,
   * or `open` once that one has gone a cooldown with no answer, which counts as its failure.
   * SECURITY: with `timeoutMs: 0` nothing but the caller's signal bounds a request, and a write called with none, as by
   * an app on the adapter, has nothing. A write that never answered held the slot, and every check was refused as
   * `half-open-busy` until it did.
   */
  private _takeProbe(): IProbe {
    const held = this._cbProbe
    if (held !== null) {
      if (iamSteadyNow() - held.since < this._cbCooldownMs) {
        throwIamError('IAM_HTTP_CIRCUIT_OPEN', { state: 'half-open-busy' })
      }
      this._cbProbe = null
      this._cbOpenedAt = iamSteadyNow()
      throwIamError('IAM_HTTP_CIRCUIT_OPEN', { state: 'open' })
    }
    const probe: IProbe = { since: iamSteadyNow() }
    this._cbProbe = probe
    return probe
  }

  /**
   * The server answered a call; `probe` when the call was the half-open probe. A probe that went a cooldown with no
   * answer was counted as failed then, so what it gets later changes nothing.
   */
  private _onCircuitSuccess(probe: IProbe | null): void {
    if (probe !== null && this._cbProbe !== probe) return
    this._cbConsecutiveFailures = 0
    this._cbOpenedAt = null
    this._cbProbe = null
  }

  /**
   * A call ended before anything was sent, as its caller gave up: frees `probe`, the half-open slot, counting neither
   * way, so the next call probes.
   * SECURITY: counted as a failure, callers that gave up, as clients that disconnected, opened the circuit while the
   * server was well, and every check was refused.
   */
  private _releaseProbe(probe: IProbe | null): void {
    if (probe !== null && this._cbProbe === probe) this._cbProbe = null
  }

  /** A call got no answer from the server; see {@link IamHttpAdapter._onCircuitSuccess}. */
  private _onCircuitFailure(probe: IProbe | null): void {
    if (probe !== null && this._cbProbe !== probe) return
    this._cbConsecutiveFailures++
    if (probe !== null) this._cbProbe = null
    if (this._cbThreshold > 0 && this._cbConsecutiveFailures >= this._cbThreshold) {
      // Opened again: a probe still in flight belongs to the half-open time that just ended.
      this._cbOpenedAt = iamSteadyNow()
      this._cbProbe = null
    }
  }

  /** Fetches with retry and returns the capped JSON body; a non-2xx response throws. */
  private async _request(path: string, init?: IHttpInit, readOpts?: IamAdapter.IReadOptions): Promise<unknown> {
    return this._fetchWithRetry(path, init, readOpts, readAnswer)
  }

  /**
   * Narrows one API row to a policy.
   * SECURITY: a mismatch is reported and throws, never dropped or returned raw; see {@link iamUnreadablePolicy}.
   */
  private _narrowPolicy(row: unknown, fallbackId: string): AccessControl.IPolicy<TAction, TResource, TRole> {
    const policy = parsePolicyRow<TAction, TResource, TRole>(row)
    if (policy !== null) return policy
    const rowId = rowIdOf(row, fallbackId)
    const issues = validatePolicy(row)
      .issues.map((i) => i.message)
      .join('; ')
    this._reportPolicyError(new Error(`Invalid policy "${rowId}": ${issues}`), rowId)
    throw iamUnreadablePolicy('http', rowId, issues)
  }

  private _narrowRole(row: unknown, fallbackId: string): AccessControl.IRole<TAction, TResource, TRole, TScope> {
    const role = parseRoleRow<TAction, TResource, TRole, TScope>(row)
    if (role !== null) return role
    const rowId = rowIdOf(row, fallbackId)
    const issues = validateRole(row)
      .issues.map((i) => i.message)
      .join('; ')
    this._reportPolicyError(new Error(`Invalid role "${rowId}": ${issues}`), rowId)
    throw iamUnreadableRole('http', rowId, issues)
  }

  /** A list endpoint must return an array; anything else is reported and rejected, never read as an empty list. */
  private _narrowList<T>(body: unknown, path: string, narrow: (row: unknown, fallbackId: string) => T): T[] {
    if (!Array.isArray(body)) {
      const got = body === null ? 'null' : typeof body
      const err = fail('IAM_HTTP_LIST_INVALID', { path, got })
      this._reportPolicyError(err, path)
      throw err
    }
    const out: T[] = []
    for (const [i, row] of body.entries()) out.push(narrow(row, `${path}[${i}]`))
    return out
  }

  /** Like {@link IamHttpAdapter._request}, but a 404 returns `null`, per the "row or null" contract of `getPolicy`/`getRole`. */
  private async _requestOrNull(path: string, init?: IHttpInit, readOpts?: IamAdapter.IReadOptions): Promise<unknown> {
    return this._fetchWithRetry(path, init, readOpts, readAnswerOrNull)
  }

  /**
   * Fetches through the circuit breaker and reads the answer with `read`, retrying transient failures (5xx, network,
   * timeout) with backoff, and a write only when it cannot have reached the server. An answer that is an error, such as
   * a 4xx, is thrown without retry.
   */
  private async _fetchWithRetry<T>(
    path: string,
    init: IHttpInit | undefined,
    readOpts: IamAdapter.IReadOptions | undefined,
    read: IReader<T>,
  ): Promise<T> {
    // SECURITY: a call whose caller gave up before it began is never sent, and takes no probe or retry budget.
    const given = readOpts?.signal
    if (given?.aborted) throw given.reason
    const state = this._circuitState()
    if (state === 'open') {
      throwIamError('IAM_HTTP_CIRCUIT_OPEN', { state: 'open' })
    }
    const probe = state === 'half-open' ? this._takeProbe() : null
    // SECURITY: a write is sent again only when it cannot have reached the server (`neverSent`). After any status, a 5xx
    // from a gateway included, or a connection cut or timed out once the request went out, the server may have applied
    // it, and a second copy could land after a later write: a grant sent again after its revoke gives it back.
    const isWrite = init?.method !== undefined

    // The caller's own signal ended the call, such as the engine's `adapterTimeoutMs`: trying again cannot help, since
    // the signal stays aborted.
    const callerGaveUp = (): boolean => readOpts?.signal?.aborted === true
    // SECURITY: a write has one deadline, `timeoutMs` from the call's start, across all its tries: by then the engine,
    // whose `adapterTimeoutMs` is 5 s too by default, has most likely reported it failed. A write the engine hands its
    // signal to stops at that signal too; one called with no signal, as by an app on the adapter, has the deadline only.
    // A write whose `headers()` hung past `timeoutMs` was tried again after the backoff with a whole `timeoutMs` of its
    // own, went out after that report, and could land after the caller's revoke. With `timeoutMs: 0` nothing bounds a
    // write, so it is tried once.
    const deadline = isWrite && this._timeoutMs > 0 ? iamSteadyNow() + this._timeoutMs : undefined
    const tries = isWrite && deadline === undefined ? 0 : this._retries
    const pastDeadline = (): boolean => deadline !== undefined && iamSteadyNow() >= deadline
    const giveUp = (err: unknown): never => {
      this._onCircuitFailure(probe)
      throw this._safe(err)
    }

    let attempt = 0
    let lastError: unknown
    while (attempt <= tries) {
      let answer: IAnswer<T>
      try {
        answer = await this._fetchOnce(path, init, readOpts, read, deadline)
      } catch (err) {
        // No status below 500 came back in time, so this counts against the server, whoever gave up.
        lastError = err
        const again = isTransientError(err) && (!isWrite || neverSent(err))
        if (!again || attempt === tries || callerGaveUp() || pastDeadline()) giveUp(err)
        await this._backoff(attempt++, readOpts?.signal)
        // A backoff that ends after the caller gave up, or past a write's deadline, sends nothing more.
        if (callerGaveUp() || pastDeadline()) giveUp(err)
        continue
      }
      if (answer.kind === 'stopped') {
        this._releaseProbe(probe)
        throw this._safe(answer.error)
      }
      // A read whose body was cut off after the status is retried like one that got no answer. When the caller gave
      // up, the status counts as the server's answer, as it did before the body was part of the attempt.
      if (answer.kind === 'cut' && !isWrite && !callerGaveUp()) {
        lastError = answer.error
        if (attempt === tries) giveUp(answer.error)
        await this._backoff(attempt++, readOpts?.signal)
        if (callerGaveUp()) giveUp(answer.error)
        continue
      }
      // The server answered, so the circuit closes even when the answer is an error.
      this._onCircuitSuccess(probe)
      if (answer.kind === 'value') return answer.value
      throw this._safe(answer.error)
    }
    this._onCircuitFailure(probe)
    // Reachable only if the loop never ran, which `_number` prevents; still never throw an unassigned `lastError`.
    if (lastError instanceof Error) throw this._safe(lastError)
    throwIamError('IAM_HTTP_RETRY_EXHAUSTED', { path })
  }

  /**
   * `err` as it leaves the adapter: itself, or, when a text it carries holds the user or password of `baseUrl`, a copy
   * with them taken out of every text, its causes included. A failure of `fetch` also loses the header values it was
   * sent with; see {@link withoutHeaderValues}. The retry rules read the error before this.
   */
  private _safe(err: unknown): unknown {
    const sent = typeof err === 'object' && err !== null ? SENT_HEADERS.get(err) : undefined
    const out = sent === undefined ? err : withoutHeaderValues(err, sent)
    return this._redact === null ? out : scrubbed(out, this._redact, 0)
  }

  /** Waits before retry `attempt + 1`, counting from zero, or until `signal` aborts, whichever comes first. */
  private async _backoff(attempt: number, signal: AbortSignal | undefined): Promise<void> {
    // Cap the backoff so a large `_retries` cannot push the delay past setTimeout's 2^31 ms limit.
    const exp = Math.min(this._backoffMs * 2 ** attempt, 60_000)
    const delay = exp + Math.floor(Math.random() * Math.min(this._backoffMs, 5000))
    if (signal?.aborted) return
    await new Promise<void>((resolve) => {
      const done = (): void => {
        clearTimeout(timer)
        signal?.removeEventListener('abort', done)
        resolve()
      }
      const timer = setTimeout(done, delay)
      signal?.addEventListener('abort', done, { once: true })
    })
  }

  /**
   * One attempt: the request and the read of its answer, both inside `timeoutMs`, or, for a write, inside what is left
   * of it at `deadline` on the steady clock. A failure before the server sends a status below 500 throws; anything
   * after it is returned, a body cut off by the timeout or the network included.
   * NOTE: the timer stays armed until `read` is done, so a server that sends its headers and then stalls is aborted at
   * `timeoutMs` and retried, rather than held until the engine's `adapterTimeoutMs`. Each step is raced against the
   * signal, so this holds when `fetch` does not end the request on an abort; see {@link untilAborted}.
   */
  private async _fetchOnce<T>(
    path: string,
    init: IHttpInit | undefined,
    readOpts: IamAdapter.IReadOptions | undefined,
    read: IReader<T>,
    deadline?: number,
  ): Promise<IAnswer<T>> {
    // SECURITY: the timeout and the caller's signal come before `headers()`. Set up after it, a token source that never
    // answered held the half-open probe, and the breaker refused every check as `half-open-busy` until it did, long
    // after the server was back. A call whose signal ends first is refused, and nothing is sent.
    const timeout = this._timeout(deadline)
    const controllers = [readOpts?.signal, timeout.signal].filter((s): s is AbortSignal => !!s)
    const beforeSent = anySignal(controllers)
    // SECURITY: the caller's signal holds a write back until it is sent, and no longer. One on the wire runs on under
    // `timeoutMs` alone, so the engine still hears when it lands and clears its caches then: aborted, a revoke the
    // server applied later left the grant cached until `cacheTTL`. A read stops at either.
    const signal = init?.method !== undefined ? timeout.signal : beforeSent
    try {
      let own: Record<string, string>
      try {
        if (beforeSent?.aborted) throw beforeSent.reason
        const given = typeof this._headers === 'function' ? this._headers() : (this._headers ?? {})
        own = sendableHeaders(await untilAborted(Promise.resolve(given), beforeSent))
        if (beforeSent?.aborted) throw beforeSent.reason
        // Once more on the clock, for a timer that has not run yet, as when `headers()` held the event loop.
        if (deadline !== undefined && iamSteadyNow() >= deadline) throw this._timedOut()
      } catch (err) {
        // The caller gave up, and nothing went out: the server owed no answer, so the breaker does not count it.
        if (readOpts?.signal?.aborted === true && timeout.signal?.aborted !== true)
          return { kind: 'stopped', error: err }
        // Nothing has gone out yet, so even a write may be tried again.
        throw notSent(err)
      }
      const headers: Record<string, string> = namesContentType(own)
        ? { ...own }
        : { 'Content-Type': 'application/json', ...own }
      // SECURITY: `redirect: 'manual'`, and the redirect refused below, keep requests on the validated base URL (SSRF).
      // workerd refuses `redirect: 'error'`, so every request failed on Workers. `cache: 'no-store'` keeps the
      // platform's own fetch cache, such as Next's Data Cache under `fetchCache = 'default-cache'`, from keeping the
      // store's answers, which kept every revoke from the checks, past restarts.
      // WARN: it reaches no cache between the adapter and the server. A proxy or CDN with a TTL rule ignores what the
      // request asks; only the server answering `Cache-Control: no-store` keeps it from serving roles a revoke took.
      let res: Response
      try {
        const sent = this._fetch(`${this._baseUrl}${path}`, {
          ...init,
          headers,
          signal,
          redirect: 'manual',
          ...(this._sendsNoStore() && { cache: 'no-store' }),
        })
        res = await untilAborted(sent, signal, discardResponse)
      } catch (err) {
        // The retry rules read the error as it was thrown; `_safe` takes the header values out as it leaves.
        if (typeof err === 'object' && err !== null) SENT_HEADERS.set(err, own)
        else if (typeof err === 'string') throw withoutHeaderValues(err, own)
        throw err
      }
      if (isRedirect(res)) {
        // An answer from the server: it is not sent again, and the breaker counts it as one.
        discardResponse(res)
        return { kind: 'error', error: fail('IAM_HTTP_REDIRECT_REFUSED', { status: res.status }) }
      }
      if (res.status >= 500) {
        const body = await readBodyCapped(res, signal)
        throw makeTransient(fail('IAM_HTTP_RESPONSE_ERROR', { status: res.status, body }))
      }
      try {
        return { kind: 'value', value: await read(res, signal) }
      } catch (err) {
        // A 4xx whose error body the timeout cut short is still a 4xx: the capped read keeps what it got.
        return { kind: isTransientError(err) ? 'cut' : 'error', error: err }
      }
    } finally {
      timeout.clear()
    }
  }

  /**
   * Whether requests carry `cache: 'no-store'`: asked once, of a `Request` that is never sent.
   * NOTE: workerd before compat date 2024-11-11 throws on the field, in `new Request` as in `fetch`, before anything
   * is sent, so there the field is left out. Nothing is tried again without it: a request either has it or does not.
   */
  private _sendsNoStore(): boolean {
    this._noStore ??= platformTakesNoStore()
    return this._noStore
  }

  /** Per-request timeout signal; `clear` must run once the request and the read of its body settle. */
  private _timeout(deadline: number | undefined): { signal?: AbortSignal; clear: () => void } {
    if (this._timeoutMs <= 0) return { clear: () => {} }
    const ctrl = new AbortController()
    const ms = deadline === undefined ? this._timeoutMs : Math.max(0, deadline - iamSteadyNow())
    const timer = setTimeout(() => ctrl.abort(this._timedOut()), ms)
    return { signal: ctrl.signal, clear: () => clearTimeout(timer) }
  }

  /** The error a request that ran out of `timeoutMs` ends with: transient, so a read is tried again. */
  private _timedOut(): Error {
    return makeTransient(new Error(`IamHttpAdapter request timed out after ${this._timeoutMs}ms`))
  }

  /** Lists every policy via `GET /policies`. */
  async listPolicies(opts?: IamAdapter.IReadOptions): Promise<AccessControl.IPolicy<TAction, TResource, TRole>[]> {
    const body = await this._request('/policies', undefined, opts)
    return this._narrowList(body, '/policies', (row, fallbackId) => this._narrowPolicy(row, fallbackId))
  }
  /** Fetches a policy by ID, or `null` on a 404 or an empty id. */
  async getPolicy(
    id: string,
    opts?: IamAdapter.IReadOptions,
  ): Promise<AccessControl.IPolicy<TAction, TResource, TRole> | null> {
    if (typeof id !== 'string' || id.length === 0) return null
    const row = await this._requestOrNull(`/policies/${segment(id, 'policy id')}`, undefined, opts)
    return row === null ? null : this._narrowPolicy(row, id)
  }
  /** Stores or overwrites a policy via `PUT /policies`. */
  async savePolicy(
    p: AccessControl.IPolicy<TAction, TResource, TRole>,
    opts?: IamAdapter.IActorOptions,
  ): Promise<void> {
    const row = iamSavablePolicyCopy('http', p)
    assertReadableId(row.id, 'policy id')
    await this._request('/policies', { method: 'PUT', body: JSON.stringify(row) }, writeOpts(opts))
  }
  /**
   * Throws `IAM_HTTP_ID_INVALID` for an id this adapter cannot put in a URL, as its writes would. `import` asks it of
   * every id before its first write.
   */
  assertWritableId(kind: 'policy' | 'role', id: string): void {
    assertReadableId(id, kind === 'policy' ? 'policy id' : 'role id')
  }
  /** Removes a policy by ID via DELETE. */
  async deletePolicy(id: string, opts?: IamAdapter.IWriteOptions): Promise<void> {
    await this._request(`/policies/${segment(id, 'policy id')}`, { method: 'DELETE' }, writeOpts(opts))
  }

  /** Lists every role via `GET /roles`. */
  async listRoles(opts?: IamAdapter.IReadOptions): Promise<AccessControl.IRole<TAction, TResource, TRole, TScope>[]> {
    const body = await this._request('/roles', undefined, opts)
    return this._narrowList(body, '/roles', (row, fallbackId) => this._narrowRole(row, fallbackId))
  }
  /** Fetches a role by ID, or `null` on a 404 or an empty id. */
  async getRole(
    id: string,
    opts?: IamAdapter.IReadOptions,
  ): Promise<AccessControl.IRole<TAction, TResource, TRole, TScope> | null> {
    if (typeof id !== 'string' || id.length === 0) return null
    const row = await this._requestOrNull(`/roles/${segment(id, 'role id')}`, undefined, opts)
    return row === null ? null : this._narrowRole(row, id)
  }
  /** Stores or overwrites a role via `PUT /roles`. */
  async saveRole(
    r: AccessControl.IRole<TAction, TResource, TRole, TScope>,
    opts?: IamAdapter.IActorOptions,
  ): Promise<void> {
    const row = iamSavableRoleCopy('http', r)
    assertReadableId(row.id, 'role id')
    await this._request('/roles', { method: 'PUT', body: JSON.stringify(row) }, writeOpts(opts))
  }
  /**
   * Removes a role by ID via DELETE; `http-compliance.test.ts` has a reference server.
   * WARN: the server must also drop the role's grants, as `ON DELETE CASCADE` does; this adapter cannot sweep them.
   */
  async deleteRole(id: string, opts?: IamAdapter.IWriteOptions): Promise<void> {
    await this._request(`/roles/${segment(id, 'role id')}`, { method: 'DELETE' }, writeOpts(opts))
  }

  /**
   * Lists a subject's unscoped role IDs via `GET /subjects/{id}/roles`; a malformed entry fails the whole read.
   * SECURITY: the server must omit scoped roles (see {@link IamHttpAdapter.getSubjectScopedRoles}); mixing them in grants too much.
   */
  async getSubjectRoles(subjectId: string, opts?: IamAdapter.IReadOptions): Promise<TRole[]> {
    if (typeof subjectId !== 'string' || subjectId.length === 0) return []
    const raw: unknown = await this._request(`/subjects/${segment(subjectId, 'subject id')}/roles`, undefined, opts)
    return parseHttpSubjectRoles<TRole>(raw, subjectId)
  }
  /**
   * Lists a subject's scoped `(role, scope)` assignments via `GET /subjects/{id}/scoped-roles`, each with the
   * `attributes` the server sent for it. A grant whose `startsAt` / `expiresAt` window does not hold now is left out. A
   * malformed entry throws, a window that is not RFC 3339 text with a zone too, and a bag that does not read throws
   * `IAM_ATTRIBUTES_CORRUPT`. With `storesGrantWindows: false`, a grant that has a window throws.
   */
  async getSubjectScopedRoles(
    subjectId: string,
    opts?: IamAdapter.IReadOptions,
  ): Promise<IamRequest.IScopedRole<TRole, TScope>[]> {
    if (typeof subjectId !== 'string' || subjectId.length === 0) return []
    const raw: unknown = await this._request(
      `/subjects/${segment(subjectId, 'subject id')}/scoped-roles`,
      undefined,
      opts,
    )
    return parseHttpSubjectScopedRoles<TRole, TScope>(raw, subjectId, this.storesGrantWindows)
  }
  /**
   * Epoch ms of the earliest `startsAt` / `expiresAt` among the subject's scoped grants that is ahead of a clock read
   * before the request, or `null` when there is none. Reads `GET /subjects/{id}/scoped-roles` again, one more request
   * per subject the engine loads, and throws for an answer the scoped read would throw for. With
   * `storesGrantWindows: false` it answers `null` and sends nothing.
   * SECURITY: the engine caps the subject's cache entry here. Without it, a grant read just before its `expiresAt` kept
   * granting, and one read just before its `startsAt` kept out, for up to `cacheTTL`. `GET /subjects/{id}/roles`
   * answers ids, which carry no window, so no global grant has a bound here.
   */
  async getSubjectGrantBoundary(subjectId: string, opts?: IamAdapter.IReadOptions): Promise<number | null> {
    if (!this.storesGrantWindows || typeof subjectId !== 'string' || subjectId.length === 0) return null
    // Before the request, as Drizzle reads it before its query: a bound that passes while the request is out is named.
    const now = Date.now()
    const raw: unknown = await this._request(
      `/subjects/${segment(subjectId, 'subject id')}/scoped-roles`,
      undefined,
      opts,
    )
    let next: number | null = null
    for (const row of readHttpScopedRows(raw, subjectId, true)) {
      for (const bound of [row.startsAt, row.expiresAt]) {
        if (bound !== null && bound > now && (next === null || bound < next)) next = bound
      }
    }
    return next
  }
  /**
   * Grants a role to a subject, optionally within a scope.
   * NOTE: the server decides whether the role exists; its non-2xx refusal surfaces as a throw.
   */
  async assignRole(subjectId: string, roleId: TRole, scope?: TScope, opts?: IamAdapter.IAssignOptions): Promise<void> {
    this.assertWritableGrant(subjectId, roleId, scope, opts)
    await this._request(
      `/subjects/${segment(subjectId, 'subject id')}/roles`,
      { method: 'POST', body: JSON.stringify({ roleId, scope }) },
      writeOpts(opts),
    )
  }
  /**
   * Throws, as `assignRole` would, for a grant this adapter cannot write. The engine asks it of both ends of a scope
   * move it makes as a grant and a revoke, and of every row of a grant batch, before its first write.
   */
  assertWritableGrant(subjectId: string, roleId: TRole, scope?: TScope, opts?: IamAdapter.IAssignOptions): void {
    iamAssertAssignableScope('http', scope)
    iamAssertNoAssignOptions('http', opts)
    // The id travels in the body here and in the path on revoke, so only `segment` used to see it: an id
    // holding `/` assigned cleanly and then failed every `revokeRole`. Reads and writes share the invariant.
    assertReadableId(roleId, 'role id')
    // The scope travels in the query on revoke, so it meets the same rule here.
    if (scope !== undefined) inUrl(scope, 'scope')
    this._assertRevocable(subjectId, roleId, scope)
  }
  /**
   * Moves the subject's grant of `roleId` at `fromScope` to `toScope`, and only that grant, in one
   * `PATCH /subjects/{id}/roles/{roleId}` with `{ fromScope, toScope }`, `null` for no scope. The server answers
   * `{ "moved": true }` or, holding no such grant and writing nothing, `{ "moved": false }`.
   * SECURITY: the engine moved a grant here as a `DELETE` and then a `POST`. Between them the subject held neither, so
   * a ban was lifted, and a `POST` that failed after the `DELETE` left it lifted. A server with no such route answers
   * 404, which throws with nothing written.
   * SECURITY: an answer with no boolean `moved` throws `IAM_ENGINE_SCOPE_MOVE_FAILED` with `reason: 'unread'`: the
   * subject holds the old grant or the new one, and `false` would tell the engine nothing was written.
   */
  async updateAssignmentScope(
    subjectId: string,
    roleId: TRole,
    fromScope: TScope | undefined,
    toScope: TScope | undefined,
  ): Promise<boolean> {
    iamAssertAssignableScope('http', fromScope, 'lookup')
    if (fromScope !== undefined) inUrl(fromScope, 'scope')
    // The moved grant must be one this adapter can revoke later, as a grant `assignRole` writes.
    this.assertWritableGrant(subjectId, roleId, toScope)
    const answer: unknown = await this._request(
      `/subjects/${segment(subjectId, 'subject id')}/roles/${segment(roleId, 'role id')}`,
      { body: JSON.stringify({ fromScope: fromScope ?? null, toScope: toScope ?? null }), method: 'PATCH' },
    )
    const moved: unknown =
      typeof answer === 'object' && answer !== null && !Array.isArray(answer) ? Reflect.get(answer, 'moved') : undefined
    if (typeof moved === 'boolean') return moved
    throw fail('IAM_ENGINE_SCOPE_MOVE_FAILED', { reason: 'unread' })
  }
  /**
   * Refuses a grant whose revoke URL a server could not take, before anything is sent.
   * SECURITY: a 1024-unit CJK subject and scope make an 18 KB revoke URL, which Node's server answers with 431, so the
   * grant could be given and never taken back by its scope. `revokeRole` measures nothing, so a grant stored before
   * 6.1.0 can still be tried.
   */
  private _assertRevocable(subjectId: string, roleId: string, scope: string | undefined): void {
    if (scope !== undefined && scope.length > MAX_ID_LENGTH) {
      throwIamError('IAM_HTTP_ID_INVALID', { field: 'scope', reason: 'too-long', length: scope.length })
    }
    const query = scope !== undefined ? `?scope=${inUrl(scope, 'scope')}` : ''
    const path = `/subjects/${segment(subjectId, 'subject id')}/roles/${segment(roleId, 'role id')}${query}`
    // The URL as fetch sends it. Counted as one byte a character after the base, an apostrophe in the scope, which
    // fetch sends in a query as `%27`, made a grant this took need a revoke URL of about 10 KiB.
    const length = utf8Length(new URL(`${this._baseUrl}${path}`).href)
    if (length > MAX_REVOKE_URL_BYTES) {
      throwIamError('IAM_HTTP_ID_INVALID', {
        field: 'revoke url',
        length,
        limit: MAX_REVOKE_URL_BYTES,
        reason: 'url-too-long',
      })
    }
  }
  /** Removes a role assignment from a subject; `scope`, when given, is sent as a query param. */
  async revokeRole(subjectId: string, roleId: TRole, scope?: TScope, opts?: IamAdapter.IRevokeOptions): Promise<void> {
    iamAssertAssignableScope('http', scope, 'lookup')
    const params = scope !== undefined ? `?scope=${inUrl(scope, 'scope')}` : ''
    await this._request(
      `/subjects/${segment(subjectId, 'subject id')}/roles/${segment(roleId, 'role id')}${params}`,
      { method: 'DELETE' },
      writeOpts(opts),
    )
  }
  /** Fetches a subject's attribute bag; a response that is not a flat object of scalars throws. */
  async getSubjectAttributes(subjectId: string, opts?: IamAdapter.IReadOptions): Promise<IamPrimitives.Attributes> {
    if (typeof subjectId !== 'string' || subjectId.length === 0) return {}
    const raw: unknown = await this._request(
      `/subjects/${segment(subjectId, 'subject id')}/attributes`,
      undefined,
      opts,
    )
    return parseHttpSubjectAttributes(raw, subjectId)
  }
  /** Shallow-merges an attribute patch into the subject's bag via PATCH. */
  async setSubjectAttributes(
    subjectId: string,
    attrs: IamPrimitives.Attributes,
    opts?: IamAdapter.IActorOptions,
  ): Promise<void> {
    iamAssertAttributesParam('http', subjectId, attrs)
    await this._request(
      `/subjects/${segment(subjectId, 'subject id')}/attributes`,
      { method: 'PATCH', body: JSON.stringify(attrs) },
      writeOpts(opts),
    )
  }
}

/**
 * The options a write hands `_request`: its `signal` only, as a read's are. Every other field stays out of the request.
 * SECURITY: a write that took no signal was still sent once the engine had given up on it: see
 * {@link IamAdapter.IWriteOptions}.
 */
function writeOpts(opts: IamAdapter.IWriteOptions | undefined): IamAdapter.IReadOptions | undefined {
  return opts?.signal === undefined ? undefined : { signal: opts.signal }
}

/**
 * Reads up to 200 chars of the response body, for error messages. Stops, keeping what it has, once `signal` aborts.
 * NOTE: the reader is cancelled however the read ends, which closes the connection when an abort did not.
 */
async function readBodyCapped(res: Response, signal?: AbortSignal): Promise<string> {
  // SECURITY: stream with a 4 KB cap; `res.text()` would buffer a hostile multi-GB body first.
  const MAX_BYTES = 4096
  const reader = res.body?.getReader()
  if (!reader) {
    try {
      const t = await untilAborted(res.text(), signal)
      return t.length <= 200 ? t : `${t.slice(0, 200)}...(truncated)`
    } catch {
      return ''
    }
  }
  const decoder = new TextDecoder()
  let acc = ''
  let bytes = 0
  try {
    while (bytes < MAX_BYTES) {
      const { value, done } = await untilAborted(reader.read(), signal)
      if (done) break
      bytes += value.byteLength
      acc += decoder.decode(value, { stream: true })
      if (bytes >= MAX_BYTES) break
    }
    acc += decoder.decode()
  } catch {
    /* swallow stream errors; partial body is fine for diagnostics */
  } finally {
    void reader.cancel().catch(() => {})
  }
  if (acc.length <= 200) return acc
  return `${acc.slice(0, 200)}...(truncated)`
}

/**
 * Reads a JSON body as `unknown` for callers to validate; an empty body is `undefined`, not a parse error. Throws the
 * signal's reason once `signal` aborts.
 * SECURITY: refuses a body over 4 MiB while streaming, so a hostile remote cannot OOM us before `JSON.parse`.
 */
async function readJsonCapped(res: Response, signal?: AbortSignal): Promise<unknown> {
  const MAX_BYTES = 4 * 1024 * 1024
  // `204 No Content` and `205 Reset Content` are bodiless by definition.
  if (res.status === 204 || res.status === 205) return undefined
  const reader = res.body?.getReader()
  if (!reader) {
    const raw = await untilAborted(res.text(), signal)
    // A response of a caller's `fetch` with no body stream is read whole first; it is held to the same cap.
    if (raw.length > MAX_BYTES / 3 && utf8Length(raw) > MAX_BYTES) {
      throwIamError('IAM_HTTP_RESPONSE_TOO_LARGE', { capBytes: MAX_BYTES })
    }
    return raw === '' ? undefined : JSON.parse(raw)
  }
  const decoder = new TextDecoder()
  let text = ''
  let bytes = 0
  try {
    for (;;) {
      const { value, done } = await untilAborted(reader.read(), signal)
      if (done) break
      bytes += value.byteLength
      // Over the cap, not at it: a body of exactly 4 MiB is read, as the docs say.
      if (bytes > MAX_BYTES) throwIamError('IAM_HTTP_RESPONSE_TOO_LARGE', { capBytes: MAX_BYTES })
      text += decoder.decode(value, { stream: true })
    }
    text += decoder.decode()
  } finally {
    void reader.cancel().catch(() => {})
  }
  return text === '' ? undefined : JSON.parse(text)
}

/** A 2xx's body as JSON; any other status throws `IAM_HTTP_RESPONSE_ERROR` with the start of its body. */
async function readAnswer(res: Response, signal: AbortSignal | undefined): Promise<unknown> {
  if (!res.ok) {
    throwIamError('IAM_HTTP_RESPONSE_ERROR', { status: res.status, body: await readBodyCapped(res, signal) })
  }
  return readJsonCapped(res, signal)
}

/** {@link readAnswer} for a row looked up by id: a 404 means no row, and so does a bodiless success. */
async function readAnswerOrNull(res: Response, signal: AbortSignal | undefined): Promise<unknown> {
  if (res.status === 404) return null
  return (await readAnswer(res, signal)) ?? null
}

function parseHttpSubjectAttributes(value: unknown, subjectId: string): IamPrimitives.Attributes {
  const attrs = iamNarrowAttributes(value)
  if (attrs === null) {
    throwIamError('IAM_ATTRIBUTES_CORRUPT', { adapter: 'http', subjectId, reason: 'not-object' })
  }
  return attrs
}

/** Names the malformed element's type without echoing it, so a bad payload cannot be reflected into the error. */
function describeEntry(entry: unknown): string {
  if (entry === null) return 'null'
  if (Array.isArray(entry)) return 'array'
  if (typeof entry === 'string') return entry.length === 0 ? 'empty string' : 'string'
  return typeof entry
}

function parseHttpSubjectRoles<TRole extends string>(value: unknown, subjectId: string): TRole[] {
  if (!Array.isArray(value)) {
    const got = value === null ? 'null' : typeof value
    throwIamError('IAM_HTTP_SUBJECT_ROLES_INVALID', { subjectId, reason: 'not-array', got })
  }
  const roles: TRole[] = []
  for (let i = 0; i < value.length; i++) {
    const entry: unknown = value[i]
    // SECURITY: a dropped grant retires every policy whose `targets.roles` names it, turning a deny into an allow.
    if (typeof entry !== 'string' || entry.length === 0) {
      throwIamError('IAM_HTTP_SUBJECT_ROLES_INVALID', {
        subjectId,
        reason: 'entry-invalid',
        index: i,
        got: describeEntry(entry),
      })
    }
    roles.push(iamAsRoleLiteral(entry))
  }
  return roles
}

/** One scoped grant a server answered, its role and scope checked and its bounds read as epoch ms. */
interface IHttpScopedRow {
  readonly role: string
  readonly scope: string
  readonly startsAt: number | null
  readonly expiresAt: number | null
  readonly attributes: unknown
  readonly index: number
}

/**
 * Every grant of a `GET /subjects/{id}/scoped-roles` answer, or a throw for the first one that does not read: not an
 * object, no non-empty `role` or `scope`, or a bound {@link grantBound} refuses. With `windows` false, a grant with a
 * bound throws `'entry-window-undeclared'`. The bag is left as sent, for the reader to judge.
 */
function readHttpScopedRows(value: unknown, subjectId: string, windows: boolean): IHttpScopedRow[] {
  if (!Array.isArray(value)) {
    const got = value === null ? 'null' : typeof value
    throwIamError('IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID', { subjectId, reason: 'not-array', got })
  }
  const rows: IHttpScopedRow[] = []
  for (let i = 0; i < value.length; i++) {
    const entry: unknown = value[i]
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      throwIamError('IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID', {
        subjectId,
        reason: 'entry-not-object',
        index: i,
        got: describeEntry(entry),
      })
    }
    const role = Reflect.get(entry, 'role')
    const scope = Reflect.get(entry, 'scope')
    // The endpoints are disjoint by contract, so an unscoped row here is the server mixing them, not a global grant.
    if (typeof role !== 'string' || role.length === 0 || typeof scope !== 'string' || scope.length === 0) {
      throwIamError('IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID', {
        subjectId,
        reason: 'entry-fields-invalid',
        index: i,
        role: describeEntry(role),
        scope: describeEntry(scope),
      })
    }
    const startsAt = grantBound(Reflect.get(entry, 'startsAt'), 'startsAt', subjectId, i, windows)
    const expiresAt = grantBound(Reflect.get(entry, 'expiresAt'), 'expiresAt', subjectId, i, windows)
    rows.push({ attributes: Reflect.get(entry, 'attributes'), expiresAt, index: i, role, scope, startsAt })
  }
  return rows
}

/**
 * The scoped grants a server answered, each `{ role, scope }` with its `attributes` when it sent a bag, and only those
 * whose window holds now. Any other field of a row is left out.
 */
function parseHttpSubjectScopedRoles<TRole extends string, TScope extends string>(
  value: unknown,
  subjectId: string,
  windows: boolean,
): IamRequest.IScopedRole<TRole, TScope>[] {
  const rows = readHttpScopedRows(value, subjectId, windows)
  // Once, after the answer came, so every grant is judged at one instant.
  const now = Date.now()
  const out: IamRequest.IScopedRole<TRole, TScope>[] = []
  for (const row of rows) {
    // SECURITY: up to 6.0.0 the window was dropped, so a grant that had ended kept granting. Read as Drizzle reads
    // one: live in `[startsAt, expiresAt)`, an absent bound open, and a bound it cannot read throws.
    if (row.startsAt !== null && now < row.startsAt) continue
    if (row.expiresAt !== null && now >= row.expiresAt) continue
    // SECURITY: up to 6.0.0 the bag was dropped and the grant kept, so the role still granted while a deny reading
    // `subject.grants.0.attributes.suspended` missed. A bag that does not read fails the read, so the check denies. The
    // bag of a grant left out is not read, as on Drizzle.
    const attributes = grantAttributes(row.attributes, subjectId, row.index)
    out.push({
      role: iamAsRoleLiteral(row.role),
      scope: iamAsScopeLiteral(row.scope),
      ...(attributes !== undefined && { attributes }),
    })
  }
  return out
}

/**
 * A scoped grant's `attributes` as the server sent them: `undefined` for none, absent or `null`, or the bag as
 * {@link iamNarrowAttributes} reads a stored one. Any other value throws `IAM_ATTRIBUTES_CORRUPT`, naming the grant's
 * `index` and never the bag.
 */
function grantAttributes(value: unknown, subjectId: string, index: number): IamPrimitives.Attributes | undefined {
  if (value === undefined || value === null) return undefined
  const attrs = iamNarrowAttributes(value)
  if (attrs === null) {
    throwIamError('IAM_ATTRIBUTES_CORRUPT', { adapter: 'http', index, reason: 'not-object', subjectId })
  }
  return attrs
}

/**
 * RFC 3339 date-time with a zone, as `Date.prototype.toJSON` writes one: `2027-01-05T00:00:00.000Z`, or with a numeric
 * offset such as `+05:30`, the fraction up to 9 digits.
 */
const RFC3339_INSTANT = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:Z|([+-])(\d{2}):(\d{2}))$/

/**
 * Epoch ms of a grant bound as the server sent it, or `null` for none, absent or `null`. Anything but
 * {@link RFC3339_INSTANT} text naming an instant that exists throws `IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID` with
 * `reason: 'entry-window-invalid'`, naming the field and the value's type, never its text. With `windows` false, any
 * bound throws `'entry-window-undeclared'`.
 * SECURITY: a number is refused, since epoch seconds and epoch ms cannot be told apart: seconds read as ms put a ban's
 * end, or an allow's start, in 1970. Text with no zone is refused, since `Date` reads it at the process's own zone, and
 * so is a day or an hour that does not exist, such as February 30, which `Date.parse` reads as March 2.
 * SECURITY: under `storesGrantWindows: false` no boundary is asked, so a bound the read honoured would not end the
 * engine's cache entry, and the grant kept its state for up to `cacheTTL`.
 */
function grantBound(
  value: unknown,
  field: 'startsAt' | 'expiresAt',
  subjectId: string,
  index: number,
  windows: boolean,
): number | null {
  if (value === undefined || value === null) return null
  const got = describeEntry(value)
  if (!windows) {
    throwIamError('IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID', {
      field,
      got,
      index,
      reason: 'entry-window-undeclared',
      subjectId,
    })
  }
  const at = typeof value === 'string' ? instantOf(value) : undefined
  if (at !== undefined) return at
  return throwIamError('IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID', {
    field,
    got,
    index,
    reason: 'entry-window-invalid',
    subjectId,
  })
}

/**
 * Epoch ms of {@link RFC3339_INSTANT} text, or `undefined` for other text or a date, time or offset that does not exist.
 * NOTE: the calendar is checked by hand, as Drizzle's Postgres schema reads a `timestamptz`: `setUTCFullYear`, not
 * `Date.UTC`, which reads a year from 0 to 99 as one from 1900 to 1999.
 */
function instantOf(text: string): number | undefined {
  const match = RFC3339_INSTANT.exec(text)
  if (match === null) return undefined
  const [, yearText, monthText, dayText, hourText, minuteText, secondText, fraction, sign, zoneHours, zoneMinutes] =
    match
  const year = Number(yearText)
  const month = Number(monthText)
  const day = Number(dayText)
  const hour = Number(hourText)
  const minute = Number(minuteText)
  const second = Number(secondText)
  const offsetHours = Number(zoneHours ?? 0)
  const offsetMinutes = Number(zoneMinutes ?? 0)
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) return undefined
  if (offsetHours > 23 || offsetMinutes > 59) return undefined
  const at = new Date(0)
  at.setUTCFullYear(year, month - 1, day)
  if (at.getUTCFullYear() !== year || at.getUTCMonth() !== month - 1 || at.getUTCDate() !== day) return undefined
  // Whole milliseconds, as a `Date` keeps them: `.1` is 100, `.123456789` is 123.
  const ms = Number((fraction ?? '').padEnd(3, '0').slice(0, 3))
  const offsetMs = (sign === '-' ? -1 : 1) * (offsetHours * 60 + offsetMinutes) * 60_000
  return at.getTime() + ((hour * 60 + minute) * 60 + second) * 1000 + ms - offsetMs
}

/** Factory around {@link IamHttpAdapter}, for callers who prefer functions to `new`. */
export function iamHttpAdapter(...args: ConstructorParameters<typeof IamHttpAdapter>): IamHttpAdapter {
  return new IamHttpAdapter(...args)
}
