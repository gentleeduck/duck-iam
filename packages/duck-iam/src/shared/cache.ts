import type { IamEngine } from '../core'
import { throwIamError } from '../core/errors'

/** Whether this runtime has a clock that only moves forward. */
const hasSteadyClock = typeof performance === 'object' && typeof performance?.now === 'function'

/**
 * Milliseconds on a clock that only moves forward, from an origin of its own. Measures how long a cached value has been
 * held. `Date.now()` where the runtime has no `performance.now()`.
 * SECURITY: `Date.now()` follows the wall clock, which NTP or a VM's time sync may set back. An entry timed on it alone
 * lived for that step on top of `cacheTTL`, so a revoked grant kept answering.
 * NOTE: `performance` is read on each call, not kept, so a test's fake clock replaces it.
 * @internal
 */
export function iamSteadyNow(): number {
  return hasSteadyClock ? performance.now() : Date.now()
}

/**
 * When a load began: `steady` on {@link iamSteadyNow}, `wall` in epoch ms. See {@link IamLRUCache.setLoaded}.
 * @internal
 */
export interface IamLoadStart {
  readonly steady: number
  readonly wall: number
}

/** A cached value, linked to the entries used just before and just after it. */
interface ICacheEntry<V> {
  readonly key: string
  readonly value: V
  /** Epoch ms, exclusive. */
  readonly expiresAt: number
  /** {@link iamSteadyNow} ms, exclusive. The entry lapses at whichever of the two comes first. */
  readonly lapsesAt: number
  older: ICacheEntry<V> | undefined
  newer: ICacheEntry<V> | undefined
}

/**
 * LRU cache with TTL expiry. Used by {@link IamEngine} for policies, roles and subjects.
 * PERF: the order of use is a linked list. Deleting a key and adding it again would keep the map itself in that order,
 * but a `Map` leaves a dead slot behind for every delete: with 10,000 entries held, the busiest keys cost 14us a read.
 *
 * @template V - Type of cached values.
 */
export class IamLRUCache<V> {
  private _map = new Map<string, ICacheEntry<V>>()
  private _oldest: ICacheEntry<V> | undefined
  private _newest: ICacheEntry<V> | undefined
  private _maxSize: number
  private _ttl: number
  private _hits = 0
  private _misses = 0

  /**
   * @param maxSize - Max entries before the least recently used one is evicted.
   * @param ttlMs - Time-to-live per entry, in milliseconds.
   * @throws `IAM_CACHE_CONFIG_INVALID` when either is non-finite, `maxSize < 1`, or `ttlMs < 0`.
   */
  constructor(maxSize: number, ttlMs: number) {
    if (!Number.isFinite(maxSize) || maxSize < 1) {
      throwIamError('IAM_CACHE_CONFIG_INVALID', { field: 'maxSize', got: maxSize, constraint: '>= 1' })
    }
    if (!Number.isFinite(ttlMs) || ttlMs < 0) {
      throwIamError('IAM_CACHE_CONFIG_INVALID', { field: 'ttlMs', got: ttlMs, constraint: '>= 0' })
    }
    this._maxSize = maxSize
    this._ttl = ttlMs
  }

  /**
   * Whether `entry` has not yet lapsed as of `now` and `steady` (defaulting to the current instant).
   * NOTE: `>=`, not `>`: `expiresAt` is exclusive, as it is for grants, so a `notAfter` cap holds to the millisecond.
   * Shared by every reader below, so none can drift from this on when an entry counts as expired.
   * SECURITY: both clocks, so a wall clock set back cannot keep an entry, and a test that moves only `Date.now()` still
   * ends one.
   */
  private _isLive(
    entry: { expiresAt: number; lapsesAt: number },
    now: number = Date.now(),
    steady: number = iamSteadyNow(),
  ): boolean {
    return now < entry.expiresAt && steady < entry.lapsesAt
  }

  /** Puts an entry that is not in the list at its newest end. */
  private _append(entry: ICacheEntry<V>): void {
    entry.older = this._newest
    entry.newer = undefined
    if (this._newest) this._newest.newer = entry
    else this._oldest = entry
    this._newest = entry
  }

  /** Takes an entry out of the list and leaves the map alone. */
  private _unlink(entry: ICacheEntry<V>): void {
    if (entry.older) entry.older.newer = entry.newer
    else this._oldest = entry.newer
    if (entry.newer) entry.newer.older = entry.older
    else this._newest = entry.older
  }

  /** Takes an entry out of both. */
  private _remove(entry: ICacheEntry<V>): void {
    this._map.delete(entry.key)
    this._unlink(entry)
  }

  /** Returns the value and marks it most recently used; `undefined` when missing or expired. */
  get(key: string): V | undefined {
    const entry = this._map.get(key)
    if (!entry || !this._isLive(entry)) {
      if (entry) this._remove(entry)
      this._misses++
      return undefined
    }
    if (entry !== this._newest) {
      this._unlink(entry)
      this._append(entry)
    }
    this._hits++
    return entry.value
  }

  /**
   * The value under `key`, or `undefined` when absent or lapsed. Moves neither LRU order nor stats.
   * NOTE: for internal reads a request did not ask for; `get` would record a hit or miss that skews `cacheHitRate`.
   */
  peek(key: string): V | undefined {
    const entry = this._map.get(key)
    if (!entry) return undefined
    return this._isLive(entry) ? entry.value : undefined
  }

  /**
   * Epoch ms the entry under `key` expires at, or `undefined` when absent or lapsed. Moves neither LRU order nor stats.
   * NOTE: lets a derived cache inherit its source's expiry via {@link IamLRUCache.set}'s `notAfter` instead of a fresh full TTL.
   */
  expiresAt(key: string): number | undefined {
    const entry = this._map.get(key)
    if (!entry) return undefined
    const now = Date.now()
    const steady = iamSteadyNow()
    if (!this._isLive(entry, now, steady)) return undefined
    return Math.min(entry.expiresAt, now + (entry.lapsesAt - steady))
  }

  /**
   * {@link iamSteadyNow} ms the entry under `key` lapses at, or `undefined` when absent or lapsed.
   * NOTE: for a derived cache's `lapsesBy`, as {@link IamLRUCache.expiresAt} is for its `notAfter`.
   * @internal
   */
  lapsesAt(key: string): number | undefined {
    const entry = this._map.get(key)
    if (!entry || !this._isLive(entry)) return undefined
    return entry.lapsesAt
  }

  /** Hit/miss counters + current size. */
  get stats(): { hits: number; misses: number; size: number } {
    return { hits: this._hits, misses: this._misses, size: this._map.size }
  }

  /** Zeroes the hit and miss counters without clearing stored entries. */
  resetStats(): void {
    this._hits = 0
    this._misses = 0
  }

  /**
   * Stores `value` with a fresh TTL, evicting the least recently used entry at capacity.
   *
   * @param key - Cache key.
   * @param value - Value to store.
   * @param notAfter - Epoch ms the value stops being true; caps the TTL, and a past instant stores nothing. `NaN` and
   *   `-Infinity`, which name no moment, store nothing too; `Infinity` is no cap.
   */
  set(key: string, value: V, notAfter?: number): void {
    this.setLoaded(key, value, notAfter, undefined)
  }

  /**
   * {@link IamLRUCache.set}, also capped by `lapsesBy`, an {@link iamSteadyNow} instant, for a value built from other
   * cached values that lapses with the first of them. The TTL runs from `startedAt`, when the load began on both clocks,
   * when it is given: on the steady clock, and on the wall clock as well while that has not gone back since.
   * SECURITY: timed from when the answer came, a value a store gave late, or that waited out a freeze of the process,
   * was kept a TTL from then, and so older than the TTL promises. A host that sleeps, a laptop's lid or a paused VM,
   * stops the steady clock on some platforms (Bun on macOS, Node on Linux) while the wall clock goes on, so a load begun
   * before a sleep and answered after it was kept a full TTL from the wake, and a revoke made meanwhile was honored past
   * the TTL. Each clock can only shorten the entry, and an end the wall clock sets holds on the steady clock too, so a
   * wall clock set back, during the load or after it, lengthens nothing.
   * @internal
   */
  setLoaded(
    key: string,
    value: V,
    notAfter: number | undefined,
    lapsesBy: number | undefined,
    startedAt?: IamLoadStart,
  ): void {
    this.delete(key)
    const now = Date.now()
    const steady = iamSteadyNow()
    const age = startedAt === undefined || !(startedAt.steady < steady) ? 0 : steady - startedAt.steady
    let expiresAt = now + this._ttl - age
    let lapsesAt = steady + this._ttl - age
    if (startedAt !== undefined && startedAt.wall <= now) {
      const wallEnd = startedAt.wall + this._ttl
      if (wallEnd <= now) return
      // SECURITY: both clocks end the entry at the same moment, as for `notAfter` below. Cut short on the wall clock
      // alone, the entry was kept the steady clock's full TTL once the wall clock was set back after it was stored.
      if (wallEnd < expiresAt) {
        expiresAt = wallEnd
        lapsesAt = Math.min(lapsesAt, steady + (wallEnd - now))
      }
    }
    // SECURITY: `NaN` and `-Infinity` name no moment the value holds until, so it is not kept. Read as no cap, as up to
    // 6.0.0, a boundary that failed to read kept the value for the full TTL.
    if (notAfter !== undefined && notAfter !== Number.POSITIVE_INFINITY) {
      if (!(notAfter > now)) return
      if (notAfter < expiresAt) {
        expiresAt = notAfter
        lapsesAt = steady + (notAfter - now)
      }
    }
    if (lapsesBy !== undefined && lapsesBy !== Number.POSITIVE_INFINITY) {
      if (!(lapsesBy > steady)) return
      if (lapsesBy < lapsesAt) lapsesAt = lapsesBy
    }
    if (this._oldest && this._map.size >= this._maxSize) this._remove(this._oldest)
    const entry: ICacheEntry<V> = { key, value, expiresAt, lapsesAt, older: undefined, newer: undefined }
    this._map.set(key, entry)
    this._append(entry)
  }

  /** Removes one entry; `true` when it existed. */
  delete(key: string): boolean {
    const entry = this._map.get(key)
    if (entry) this._remove(entry)
    return entry !== undefined
  }

  /** Clears entries without resetting stat counters. */
  clear(): void {
    this._map.clear()
    this._oldest = undefined
    this._newest = undefined
  }

  get size(): number {
    return this._map.size
  }

  /** Iterates non-expired entries without refreshing LRU order, all judged against one snapshot instant. */
  *entries(): IterableIterator<[string, V]> {
    const now = Date.now()
    const steady = iamSteadyNow()
    for (const [key, entry] of this._map) {
      if (this._isLive(entry, now, steady)) yield [key, entry.value]
    }
  }
}

/** Factory around {@link IamLRUCache}, for callers who prefer functions to `new`. */
export function iamLRUCache<V>(...args: ConstructorParameters<typeof IamLRUCache<V>>): IamLRUCache<V> {
  return new IamLRUCache<V>(...args)
}
